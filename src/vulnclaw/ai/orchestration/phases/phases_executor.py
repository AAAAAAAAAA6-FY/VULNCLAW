# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Implementation functions for the scan executor phase (default orchestration stack)."""
import asyncio
import contextlib
import time
import ast
import json
import re
from typing import Any, Dict, List, Optional, Tuple
from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.scan_profiles import engine_allowlist_for
from vulnclaw.core.scanner import safe_request, get_engine_by_name
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import (
    cap, get_tool_path, vuln_category,
    http_budget_exhausted, http_breaker_tripped,
    set_current_engine, clear_current_engine,
)
from vulnclaw.engines.input_engines import BusinessLogicEngine
from vulnclaw.engines.auxiliary_engines import APIVersionDiffEngine, RequestSmugglingEngine, HTTP2WebSocketEngine
from vulnclaw.engines.http_engines import CachePoisonEngine
from vulnclaw.engines.base import annotate_chain_info, BaseEngine, is_transport_sentinel
from vulnclaw.deepsec.sqlmap_wrapper import SQLMapWrapper
from vulnclaw.ai.orchestration.smart_queue import is_protected_task
from vulnclaw.core.http_client import url_in_scope, parse_scope

from vulnclaw.core.task_ledger import ledger_emit


def _tid(task: Any):
    """从任务 dict 提取 task_id；缺失时显式返回 None（账本记 NO_TASK_ID，不编造 id）。"""
    try:
        return task.get("task_id") or None
    except Exception:  # noqa: BLE001 - Failure in id retrieval must not affect the main execution flow.
        return None


# ============================================================
# ============================================================
#
# · First mark as skipped (detail.reason provides an enumerated reason);
# · **Keep** complete_task (double event);
_SKIP_REASONS = frozenset({
    "d2_out_of_scope",
    "ai_engine_blacklist",
    "sp27_excluded",
    "deadline_exhausted",
    "unknown_task_type",
    # Previously, cancellation only went to logger.debug, which couldn't be found in the ledger ⇒ belongs to CT-4 'Failure degraded to 'empty''.
    "cancelled",
})


def _ledger_skipped(task_id: Any, task: Any, reason: str, kind: str, **extra: Any) -> None:
    """打一条 skipped 事件：任务**从未执行**（无 started）。

    - reason 必须在 _SKIP_REASONS 内（枚举化，便于对账归类；写错仍会落盘并带
      reason_known=False，避免因枚举拼错而静默丢事件）；
    - detail.also_completed=True 标明调用点随后仍会调 complete_task（双事件口径）；
    - 任何异常都被吞掉（ledger_emit 自身永不 raise；这里再兜一层，绝不影响扫描）。
    """
    try:
        detail: Dict[str, Any] = {
            "reason": str(reason),
            "kind": str(kind),
            "also_completed": True,
        }
        if reason not in _SKIP_REASONS:
            detail["reason_known"] = False
        for _k, _v in extra.items():
            detail[_k] = _v
        ledger_emit(
            "skipped",
            task_id=task_id,
            engine=(task.get("engine") or task.get("type")) if isinstance(task, dict) else None,
            target=(task.get("url") or task.get("target")) if isinstance(task, dict) else None,
            param=task.get("param") if isinstance(task, dict) else None,
            source="phases_executor",
            detail=detail,
        )
    except Exception:  # noqa: BLE001 - Faulty marking must not affect scanning.
        audit_suppressed()

# ============================================================
# Exception attribution: Engine bugs must not be attributed to the LLM vendor.
# ============================================================
# See docs/records/incidents/2026-09-19-exception-attribution-provider.md —— As a last resort, except has unconditionally attributed failures to the vendor ⇒ Engine's own TypeError/KeyError were all treated as vendor 500 (tested 12 times), QPS was continuously discounted, and the investigation conclusion was inaccurate, and it was not visible under the default log level. Therefore, attribution uses **whitelist** (see below _PROVIDER_HINT_TOKENS / _PROVIDER_STATUS_RE), and the rest are not touched on the LLM side.
_PROVIDER_HINT_TOKENS: Tuple[str, ...] = (
    "rate limit", "ratelimit", "rate_limit", "too many requests", "quota",
    "api error", "api 返回错误", "所有模型调用均失败", "没有可用的模型",
    "模型返回空", "返回空 choices", "内容审核", "content_filter",
    "api key", "apikey", "invalid api key",
    "server disconnected", "bad gateway", "service unavailable",
    "gateway timeout", "connection reset", "connection aborted",
    "zhipu", "bigmodel", "dashscope", "aliyuncs", "deepseek", "siliconflow",
    "moonshot", "volces", "openai", "anthropic", "chat/completions",
)

# HTTP status codes must **co-occur with HTTP/API context words** to be considered a vendor error.
_PROVIDER_STATUS_RE = re.compile(
    r"(?:http|status|api|error|错误|返回|响应|code)\D{0,16}(?:408|429|500|502|503|504)",
    re.IGNORECASE,
)


def _looks_like_provider_error(exc: BaseException) -> bool:
    """白名单式归因：该异常是否来自 **LLM 供应商调用**（而非引擎自身代码 bug）。

    True  = 超时 / 限流 / 供应商 5xx / LLM 客户端自报错误 → 照旧记 QPS 与模型健康；
    False = 引擎自身异常（AttributeError/TypeError/KeyError/ValueError/...）
            或无法归因的异常 → 只记引擎指标 + coverage，**不动 LLM 侧**。
    """
    if exc is None:
        return False
    # ① Timeout is considered a vendor/network side issue (consistent with the existing `except asyncio.TimeoutError` branch).
    if isinstance(exc, asyncio.TimeoutError):
        return True
    try:
        msg = str(exc)
    except Exception:  # noqa: BLE001 - Exception objects that explode with str() are handled as 'unattributable'
        msg = ""
    if _PROVIDER_STATUS_RE.search(msg):
        return True
    text = f"{type(exc).__name__}: {msg}"
    low = text.lower()
    if any(_tok in low for _tok in _PROVIDER_HINT_TOKENS):
        return True
    for _attr in ("status", "status_code", "code"):
        try:
            _val = getattr(exc, _attr, None)
        except Exception:  # noqa: BLE001 - Property descriptors may throw exceptions
            _val = None
        if isinstance(_val, int) and _val in (408, 429, 500, 502, 503, 504):
            return True
    if isinstance(exc, (AttributeError, TypeError, KeyError, IndexError, NameError,
                        UnboundLocalError, ZeroDivisionError, NotImplementedError,
                        ImportError, RecursionError, StopIteration)):
        return False
    return False

# ============================================================
# ============================================================
async def _ai_reshuffle_engines(self, processed: int) -> None:
    """P6-4/AI 层3：扫描中途 AI 动态重选 —— 每 N 个任务看一次中间结果，
    用 glm-4-flash 决定停哪些引擎 / 增强哪些，结果写入 _ai_engine_blacklist。

    fail-safe：连不上/超时/解析错误 → 保持现状，不影响扫描主线。
    当前执行器按引擎名黑名单消费（见 _run_one_task 顶部），不改入队侧。
    """
    if not settings.ai_reshuffle_enabled:
        return
    try:
        from vulnclaw.ai.core import get_llm_client
        client = get_llm_client()
    except Exception:  # noqa: BLE001 - LLM client 不可用时跳过重排，降级不阻断主流程
        return
    findings_by_engine: Dict[str, int] = {}
    for f in list(getattr(self, "findings", []) or []):
        eng = f.get("engine") or f.get("type") or ""
        if eng:
            findings_by_engine[eng] = findings_by_engine.get(eng, 0) + 1
    # 2026-12-01 P2-3①: `_waf_blocks` 全仓从未赋值（恒 0 死分支）。改为消费真实信号源：
    # context.review_clues 中 type=="waf_block" 的线索计数（ai/core.py generate_clues
    # 检测到 WAF 拦截时经 add_review_clue 写入；handoff.py 消费同一桶）。
    _ctx = getattr(self, "context", None)
    waf_blocks = 0
    if _ctx is not None:
        try:
            waf_blocks = sum(
                1 for _c in (getattr(_ctx, "review_clues", None) or [])
                if isinstance(_c, dict) and _c.get("type") == "waf_block"
            )
        except Exception:  # noqa: BLE001 - P2-3①: 线索桶异常不阻断 reshuffle 主线
            waf_blocks = 0
    # T12: Sealing to the registry (reshuffle.engines / .system), retain word by word, only change references.
    from vulnclaw.ai.prompt_registry import render_or_fallback as _rof

    prompt = _rof(
        "reshuffle.engines",
        "你是渗透测试战术顾问。扫描中途，根据当前统计微调引擎策略。\n"
        "\n"
        "已处理: {processed} 个任务\n"
        "各引擎命中: {engine_hits}\n"
        "WAF拦截次数: {waf_blocks}\n"
        "\n"
        "请判断：\n"
        "1. 哪些引擎该停（连续无命中/被WAF拦截，做无用功）\n"
        "2. 哪些引擎该加资源（已有命中的引擎深挖变种）\n"
        "\n"
        "只输出JSON，不要任何其他文字：\n"
        '{"stop_engines": ["x", "y"], "boost_engines": ["a", "b"], "reason": "一句话"}\n'
        "若不足以判断，输出 {}",
        processed=processed,
        engine_hits=json.dumps(findings_by_engine, ensure_ascii=False) or '尚无命中',
        waf_blocks=waf_blocks,
    )
    try:
        result = await asyncio.wait_for(
            client.ask(
                prompt,
                system=_rof("reshuffle.engines.system", "只输出JSON，不要任何其他文字。"),
                temperature=0.1, max_tokens=200, task_type="plan",
                force_json=True,
            ),
            timeout=5.0,
        )
        text = result if isinstance(result, str) else str(result)
        data = json.loads(text.strip().lstrip("```json").rstrip("```").strip())
        stop = data.get("stop_engines", []) or []
        boost = data.get("boost_engines", []) or []
        blacklist = set(getattr(self, "_ai_engine_blacklist", set()))
        for eng in stop:
            blacklist.add(str(eng))
        self._ai_engine_blacklist = blacklist
        if stop or boost:
            logger.info(
                f"🎯 [AI动态] 停止={stop} 增强={boost} | {data.get('reason', '')}"
            )
    except Exception:  # noqa: BLE001 - Enhanced item exceptions do not affect scanning
        logger.debug("suppressed exception (ai reshuffle)")
        return


def _scan_authorized_hosts(self) -> list:
    """本轮**实际授权**要扫的目标（=用户显式指定的目标，不是白名单全集）。

    ⛔ 2026-10-06 P0（法律风险，实测 35 条带 SQL payload 的请求越界）：
    `ALLOWED_SCOPE` 被当成了"**授权扫这些域**"，而它的真实语义是
    "**最多只许碰这些域**"（一个**上界**）。
    ⇒ 靶标是 `127.0.0.1` 时，白名单里的 `signup.ticketmaster.com`
    被"授权"了 ⇒ **对第三方生产站发了注入 payload**。

    复现（阳性对照，`target=127.0.0.1` + 原 `.env`）：
        parse_scope()                   = ['signup.ticketmaster.com']
        url_in_scope(越界URL, entries)  = True
        _engine_task_target_allowed(...) = (True, 'allowed_scope 白名单')← 放行！

    ⇒ 修法：**白名单降级为上界（必要非充分）**，授权集合另取
    「用户显式指定的目标」。多目标扫描（`--target` / `--target-list`）
    的每一个目标都进授权集合 ⇒ **不破坏多目标能力**。

    ⚠️ 返回 **原始字符串**而非 host：端口信息要保留。
      原实现有"同主机端口隔离"（本地多靶场 8791 vs 8090 不能串扫），
      只留 host 会把该保护弄丢 ⇒ 那本身就是回归。
    """
    out = []
    for attr in ("targets", "_targets"):
        v = getattr(self, attr, None) or []
        if isinstance(v, (list, tuple, set)):
            out.extend(str(x) for x in v if x)
    t = str(getattr(self, "target", "") or "")
    if t:
        out.append(t)
    seen, uniq = set(), []
    for x in out:
        if x and x not in seen:
            seen.add(x)
            uniq.append(x)
    return uniq


def _host_of(url: str) -> str:
    """取 URL 的小写 host；解析失败返回 ""（调用方据此 fail-closed）。"""
    from urllib.parse import urlparse as _up
    try:
        return (_up(str(url or "")).hostname or "").lower()
    except Exception:  # noqa: BLE001
        return ""


def _authority_allows(url: str, authorities) -> bool:
    """url 是否命中**某个显式授权目标**（自身 / 子域；端口须一致）。

    ⚠️ 子域语义与 `url_in_scope` 一致：授权 apex 覆盖其所有子域。
    ⚠️ 端口语义（2026-10-06 修复时保留，原实现已有）：
      防「同主机多服务（本地多靶场 8791 vs 8090）跨目标串扫」。
      判定口径与原实现一致 —— **只在两侧端口都显式给出时才比对**：
      任务带显式端口且与授权目标的显式端口不同 ⇒ 拒绝；
      任一侧端口是"默认值"（由 scheme 推出）⇒ 不因此拒绝。
      （否则`http://127.0.0.1/x` 会被 `target=http://127.0.0.1:18997/`
      误拒—— 原实现不会，这是一处回归。）
    """
    from urllib.parse import urlparse as _up
    try:
        p = _up(str(url or ""))
        host = (p.hostname or "").lower()
    except Exception:  # noqa: BLE001 - URL 解析失败视为未授权主机
        return False
    if not host:
        return False
    for a in authorities or ():
        try:
            ap = _up(str(a))
            ah = (ap.hostname or "").lower().lstrip("*.")
        except Exception:  # noqa: BLE001 - 单条 authority 解析失败跳过该条，不影响其余白名单
            continue
        if not ah or not (host == ah or host.endswith("." + ah)):
            continue
        if p.port is not None and ap.port is not None and p.port != ap.port:
            continue
        return True
    return False


def _engine_task_target_allowed(self, task) -> tuple:
    """D2: 引擎任务目标域硬约束（fail-closed）。

    ⛔ 2026-10-06 语义修正（本函数曾是 P0 越界根源）：
    原实现把"命中 `ALLOWED_SCOPE`"当作**充分授权**，于是
    **白名单里的任何域**都能被发包 —— 而 `ALLOWED_SCOPE` 的真实语义是
    **"最多只许碰这些域"（上界）**，不是"**授权去扫这些域**"。

    现语义（授权 = 上界 ∧ 显式目标，缺一不可）：
      ① **上界**：`url_in_scope()` 必须通过（不得越出 `ALLOWED_SCOPE`）；
      ② **授权**：host 必须命中**用户显式指定的目标**
        （`self.target` / 多目标集合），覆盖其子域，端口须一致。

    ⇒ `ALLOWED_SCOPE` 仍是**必要的**（防越出授权上限），
      但**不再充分**（不能凭"在白名单里"就获得发包权）。

    ⚠️ `ALLOWED_SCOPE` 未配置时上界不生效，但 ② 仍要求命中显式目标
      ⇒ 依然 fail-closed。
    """
    try:
        target = str(task.get("target", "") or "")
        if not target:
            return True, "无目标"
        host = _host_of(target)
        if not host:
            return True, "目标无 host（相对路径，交由请求层判定）"

        authorities = _scan_authorized_hosts(self)
        # ① Upper bound: Must not exceed ALLOWED_SCOPE
        entries = parse_scope()
        if entries and not url_in_scope(target, entries):
            return False, (
                f"host={host} 越出 ALLOWED_SCOPE 上界（scope={entries}）"
                "—— 不发任何请求"
            )
        # Must hit the user-specified target (including subdomain, consistent port)
        if _authority_allows(target, authorities):
            return True, "显式目标/子域"
        return False, (
            f"host={host} 未获授权（不在本轮显式目标内："
            f"{[str(a) for a in authorities] or '无'}）"
            "—— ALLOWED_SCOPE 只是上界，非授权"
        )
    except Exception as _e:  # noqa: BLE001 - 域校验内部异常统一按未授权返回，不放行
        return False, f"域校验异常: {_e}"


#: Failures not counted in the sticky blacklist — timeouts caused by **budget/clock wall** are scheduling-side signals
#:
#: Incident type (reviewed on 2026-11-09 D8): `_run_one_task` outer `wait_for(_lifecycle)`
#: Call `_sticky_mark_failed` after the deadline, second timeout for the same (engine,target,param)
#: Locks like `bundle_sem` count as part of the same budget, engine itself may not timeout at all — hence "budget insufficient"
#: Timeouts are already logged by `complete_task(success=False)` + account failed event, not needed
_STICKY_BUDGET_REASONS = frozenset(("task_timeout", "bundle_inner_timeout"))


def _sticky_mark_failed(self, task, reason: str = "engine_error") -> None:
    """D1.2: 记录 (engine,target,param) 失败次数，达阈值写墓碑黑名单。

    reason="task_timeout" 等**预算类**原因只进观测计数（`_sticky_budget_counter`），
    不写黑名单、也不污染引擎失败计数（见 `_STICKY_BUDGET_REASONS` 处的事故记录）。
    """
    if not hasattr(self, "_sticky_fail_counter"):
        self._sticky_fail_counter = {}
        self._sticky_blacklist = set()
    key = (str(task.get("engine", "")), str(task.get("target", "")), str(task.get("param", "")))
    if str(reason) in _STICKY_BUDGET_REASONS:
        _budget_counter = getattr(self, "_sticky_budget_counter", None)
        if not isinstance(_budget_counter, dict):
            _budget_counter = self._sticky_budget_counter = {}
        _budget_counter[key] = int(_budget_counter.get(key, 0)) + 1
        logger.debug(
            f"   [D1] 预算类超时（不入墓碑）: {key[0]}/{key[2]} 第"
            f" {_budget_counter[key]} 次，reason={reason}"
        )
        return
    n = self._sticky_fail_counter.get(key, 0) + 1
    self._sticky_fail_counter[key] = n
    threshold = int(settings.sticky_fail_threshold)
    if n >= threshold:
        self._sticky_blacklist.add(key)
        logger.warning(
            f"   [D1] 粘滞剔除: {key[0]}/{key[2]} 累计失败 {n} 次，后续同键任务跳过"
        )
async def _run_business_logic_scan(self):
    try:
        logger.info("🧬 [BusinessLogic] 全局扫描...")
        engine = BusinessLogicEngine()
        results = await engine.scan(
            self.target, self.session, endpoints=_global_scan_endpoints(self))
        for r in results:
            if self._dedup_key(r) not in self._seen_ut:
                self._add_finding(r)
                self._business_findings += 1
                logger.info(f"   📌 业务逻辑: {r.get('type')}")
    except Exception as e:  # noqa: BLE001 - 业务逻辑扫描失败告警后继续，不阻断整体扫描
        logger.warning(f"⚠️ 业务逻辑扫描失败: {e}")
async def _run_api_version_scan(self):
    try:
        logger.info("📌 [APIVersion] 全局扫描...")
        engine = APIVersionDiffEngine()
        results = await engine.scan(self.target, self.session)
        for r in results:
            if self._dedup_key(r) not in self._seen_ut:
                self._add_finding(r)
                self._api_version_findings += 1
                logger.info(f"   📌 API版本: {r.get('type')}")
    except Exception as e:  # noqa: BLE001 - API 版本扫描失败告警后继续
        logger.warning(f"⚠️ API版本差异扫描失败: {e}")
async def _run_smuggling_scan(self):
    try:
        logger.info("🩹 [Smuggling] 全局扫描...")
        engine = RequestSmugglingEngine()
        results = await engine.scan(self.target, self.session)
        for r in results:
            if self._dedup_key(r) not in self._seen_ut:
                self._add_finding(r)
                self._smuggling_findings += 1
                logger.info(f"   🩹 请求走私: {r.get('type')}")
    except Exception as e:  # noqa: BLE001 - 请求走私扫描失败告警后继续
        logger.warning(f"⚠️ 请求走私扫描失败: {e}")
async def _run_http2_ws_scan(self):
    try:
        logger.info("🔌 [HTTP2/WS] 全局扫描...")
        engine = HTTP2WebSocketEngine()
        results = await engine.scan(self.target, self.session)
        for r in results:
            if self._dedup_key(r) not in self._seen_ut:
                self._add_finding(r)
                self._http2_ws_findings += 1
                logger.info(f"   🔌 HTTP2/WS: {r.get('type')}")
    except Exception as e:  # noqa: BLE001 - HTTP2/WS 扫描失败告警后继续
        logger.warning(f"⚠️ HTTP2/WS扫描失败: {e}")
async def _run_cache_poison_scan(self):
    try:
        logger.info("🧬 [CachePoison] 全局扫描...")
        engine = CachePoisonEngine()
        results = await engine.scan(self.target, self.session)
        for r in results:
            if self._dedup_key(r) not in self._seen_ut:
                self._add_finding(r)
                self._cache_poison_findings += 1
                logger.info(f"   🔗 缓存投毒: {r.get('type')}")
    except Exception as e:  # noqa: BLE001 - 缓存投毒扫描失败告警后继续
        logger.warning(f"⚠️ 缓存投毒扫描失败: {e}")


async def _execute_with_limiting(self):
    if getattr(self, 'rate_limiter', None) is None:
        from vulnclaw.ai.orchestration.rate_limiter import get_rate_limiter
        self.rate_limiter = get_rate_limiter(getattr(self, 'initial_qps', 3))
        logger.warning("⚠️ [_execute_with_limiting] 自动创建 rate_limiter（兜底）")
    logger.info("⚔️ [攻击执行] 开始执行（多消费者并发模式）...")
    # sqlmap 工具优先：**每轮起点**清零预算/熔断/单飞锁。必须放在入口——
    # 放到预取之前会清掉本轮刚记的 runs_used（同一轮第二次预取会再烧满预算）；
    # 放到 worker 运行中会 clear 掉正在使用的锁（同一 URL 可能并发跑两遍 sqlmap）。
    if settings.sqli_tool_first:
        logger.info(
            "   💉 [sqlmap][tool-first] 已启用：预算 %ss/目标，最多 %s 个 URL（生产者在 worker 前预取，"
            "参数级三态消费）",
            settings.sqli_tool_budget_s, settings.sqli_tool_max_urls)
        try:
            from vulnclaw.core.sqli_tool_first import reset_sqli_tool_budget
            reset_sqli_tool_budget()
        except Exception as _rst:  # noqa: BLE001 - 预算复位失败不得中断攻击阶段
            logger.warning(f"   💉 [sqlmap] 本轮预算复位失败（忽略）: {_rst}")
    # 2026-11-22 会话过期看门狗：每轮开始清零（与 sqli 预算同口径，跨轮复用会误判）
    try:
        from vulnclaw.core.session_watchdog import reset as _wd_reset
        _wd_reset()
    except Exception:  # noqa: BLE001 - 会话看门狗复位失败不阻断本轮扫描
        audit_suppressed()
    # 2026-12-06 WAF 哨兵：每轮开始软复位（2026-12-07 Round67 破案：WAF 拦截是主机持续属性，
    # 硬 reset 在轮边界制造失忆窗口——降级态下回注失败样本时哨兵已被清空，WAF 拦截样本
    # 污染 bandit 学习回路。soft_reset 保留 degraded 态与窗口证据，只清去重集合）
    try:
        from vulnclaw.core.waf_sentinel import soft_reset as _waf_soft_reset
        _waf_soft_reset()
    except Exception:  # noqa: BLE001 - 哨兵软复位失败绝不阻塞每轮入口（fail-soft）
        audit_suppressed()
    if settings.engine_target_scope_enforce:
        from urllib.parse import urlparse as _up_d
        _mh = str(getattr(self, "target", "") or "")
        _main_host = (_up_d(_mh).hostname or "?").lower() if _mh else "?"
        _scope_entries = parse_scope()
        self._d2_enabled = True
        self._d2_scope_entries = list(_scope_entries or [])
        self._d2_authorized = [str(x) for x in _scan_authorized_hosts(self)]
        self._d2_dropped = 0
        self._d2_dropped_hosts = {}
        logger.info(
            f"   [D2] 引擎目标域硬约束 ON: 主域={_main_host} "
            f"scope(上界)={_scope_entries or '未配置(退化为仅主域)'} "
            f"授权目标={self._d2_authorized} "
            f"粘滞剔除阈值={settings.sticky_fail_threshold}"
        )
    #: Engine task concurrently reads target request capability detection results (undetected/failure → None → default static value)
    from vulnclaw.core.target_capacity_probe import get_safe_concurrency
    _profile_conc = int(getattr(self, "scan_concurrency", 0) or 0)
    if getattr(self, "scan_adaptive", False):
        try:
            from vulnclaw.core.adaptive_concurrency import get_adaptive_concurrency
            _adaptive_rec = int(await get_adaptive_concurrency().probe(self.target) or 0)
            if _adaptive_rec > 0:
                _profile_conc = _adaptive_rec
                logger.info(f"   [adaptive] 目标探测推荐并发: {_adaptive_rec}")
        except Exception as exc:  # noqa: BLE001 - noqa: : No fallback to original concurrency on detection failure
            logger.debug(f"自适应并发探测失败（忽略）: {exc}")
    MAX_CONCURRENT = _profile_conc or int(get_safe_concurrency() or settings.orchestrator_max_concurrent)
    # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
    from vulnclaw.core.target_capacity_probe import get_capacity, compute_adaptive_budget
    _worker = MAX_CONCURRENT  #: get_safe_concurrency() or static default value taken
    _cap = get_capacity()
    _avg_rt_ms = (_cap.avg_rt_ms if (_cap and _cap.probed) else 200.0)
    _pending = self.task_queue.pending_count() if hasattr(self.task_queue, "pending_count") else 0
    _outer = float((getattr(self, "_phase_budgets", {}) or {}).get(
        "scan", settings.phase_timeout_scan_s))
    attack_budget = min(compute_adaptive_budget(_pending, _worker, _avg_rt_ms), _outer - 80)
    # ============================================================
    # ------------------------------------------------------------
    #: Assuming ~24s/task), but actual single task includes WAF bypass loop / LLM judgment / 90s adaptive timeout
    # ============================================================
    if bool(settings.scan_completeness_mode):
        try:
            _epoch = float(getattr(self, "_budget_epoch_ts", 0.0)) or time.time()
            _elapsed = max(0.0, time.time() - _epoch)
            _max_scan = float(settings.max_scan_time or 3600)
            # 2026-12-07 Round68：reserve 按扫描预算比例封顶——默认 reserve=3600 与默认
            # max_scan_time=3600 相当时 _ceiling 恒 ≤0，完整性放宽机制在默认配置下是死代码
            # （MAX_SCAN_TIME ≤ 3680 的所有扫描放宽永不生效，deadline enforcer 提前清队）。
            # 短扫按 35% 比例预留后续阶段，长扫仍尊重显式 reserve 上限。
            _reserve = min(float(settings.attack_budget_reserve_s or 3600),
                           max(60.0, _max_scan * 0.35))
            _ceiling = max(0.0, (_max_scan - _elapsed) - _reserve) - 80.0
            _ceiling = min(_ceiling, float(_outer) - 80.0)
            if _ceiling > attack_budget:
                logger.info(
                    f"   [deadline] attack 预算按完整性模式放宽: {attack_budget:.0f}s → {_ceiling:.0f}s"
                    f"（全局剩余 {_max_scan - _elapsed:.0f}s − 后续阶段预留 {_reserve:.0f}s；"
                    f"队列 drain 即提前退出，不产生额外耗时）"
                )
                attack_budget = _ceiling
        except Exception:  # noqa: BLE001 - noqa: : No fallback to original adaptive value on budget relaxation failure, never block scanning
            audit_suppressed()
    # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
    # 2026-12-07 Round69：drain+hard_cap 场景 attack 预算下限提升——显式 SCAN_DRAIN_HARD_CAP_S
    # 把外层 phase 预算夹到 cap（如 100s）后，adaptive attack 预算（如 20s）远小于任务量
    # （176 任务），deadline enforcer 必然按「外层墙钟 < 最小可运行 20s」批量倒挂判败出队。
    # drain 语义=队列跑完才收尾，attack 内层预算应占外层大头（75%），只增不减。
    if bool(settings.scan_completeness_mode) and float(settings.scan_drain_hard_cap_s or 0) > 0:
        attack_budget = max(attack_budget, _outer * 0.75)
    if bool(settings.scan_completeness_mode) and float(settings.scan_drain_hard_cap_s or 0) <= 0:
        self._attack_deadline_ts = None
        logger.info("   [deadline] attack 完整性模式：队列 drain 到空，不设丢弃式截止")
    else:
        self._attack_deadline_ts = time.time() + attack_budget
    logger.info(f"   [deadline] attack 阶段预算(自适应): {attack_budget:.0f}s | 待执行={_pending} worker={_worker} rt={_avg_rt_ms:.0f}ms 外层={_outer:.0f}s")
    execute_semaphore = asyncio.Semaphore(MAX_CONCURRENT)
    count_lock = asyncio.Lock()
    processed = 0
    last_reported = 0
    queue_ended = asyncio.Event()
    async def _worker(worker_id: int):
        nonlocal processed, last_reported
        while True:
            if queue_ended.is_set():
                return
            _maybe_close_admission(self)
            if (getattr(self, "_budget_exhausted_global", False)
                    and not getattr(self, "_budget_grace_active", False)):
                try:
                    await self._sweep_budget_exhausted_tasks()
                except Exception:  # noqa: BLE001 - noqa: : No fallback to worker crash on cleanup failure
                    logger.debug("suppressed exception (budget sweep)")
                if int(getattr(self, "_rescued_core_tasks", 0) or 0) > 0:
                    self._budget_grace_active = True
                    self._budget_grace_used = 0
                else:
                    queue_ended.set()
                    return
            elif getattr(self, "_budget_grace_active", False):
                _used = int(getattr(self, "_budget_grace_used", 0) or 0) + 1
                self._budget_grace_used = _used
                _drained = False
                try:
                    _drained = bool(await self.task_queue.is_drained())
                except Exception:  # noqa: BLE001 - drain probe must never abort the budget grace path
                    _drained = False
                if _used > _BUDGET_CORE_GRACE_MAX_TASKS or _drained:
                    queue_ended.set()
                    return
            try:
                from vulnclaw.core.backpressure import get_backpressure_gate
                _bp = get_backpressure_gate()
                _pending = getattr(self, "_pending_verify", None)
                if _bp.enabled and _pending is not None:
                    while not _bp.should_proceed(len(_pending)) and not queue_ended.is_set():
                        await asyncio.sleep(_bp.poll)
            except Exception:  # noqa: BLE001 - Backpressure is an enhancement item, exceptions never affect workers
                pass
            self._dbg_workers[worker_id] = "get_next"
            full = await self.task_queue.get_next_full()
            if full is None:
                await asyncio.sleep(settings.backpressure_poll_interval_s)
                continue
            task_id, task = full
            _pick_ts = getattr(self, "_task_pick_ts", None)
            if _pick_ts is None:
                _pick_ts = dict()
                self._task_pick_ts = _pick_ts
            _pick_ts.setdefault(task_id, time.time())
            if isinstance(task, dict) and task.get("__done_sentinel__") is True:
                logger.info(f"   🏁 [w{worker_id}] 收到 sentinel，退出")
                return
            self._dbg_workers[worker_id] = f"run:{task_id}"
            logger.info(f"   ▶️ [w{worker_id}] pick {task_id} {task.get('engine', 'unknown')}/{task.get('param', '')}")
            _eng_tok = None
            try:
                #: Otherwise, the same as subsequent tasks of the worker
                _eng_tok = set_current_engine(str(task.get("engine") or ""))
                result = await self._run_one_task(task, task_id, execute_semaphore)
            except asyncio.CancelledError:
                logger.warning(f"   ⛔ [w{worker_id}] worker 被 CancelledError 终止 (task={task_id})")
                raise
            except Exception as e:  # noqa: BLE001 - 单任务异常隔离在 worker 内，不拖垮整体执行
                logger.warning(f"   ❌ [w{worker_id}] 任务异常: "
                               f"{task.get('engine', '?')}/{task.get('param', '')} - {e}")
                # 2026-11-19：瞬态失败（超时/限流/供应商 5xx）允许有界重试；
                # 引擎自身 bug 保持终态（重试只会重复同一次崩溃）。
                try:
                    await self.task_queue.complete_task(
                        task_id, success=False,
                        transient=bool(_looks_like_provider_error(e)))
                except Exception:  # noqa: BLE001 - 任务状态标记失败仅静默审计，不影响 worker 继续
                    audit_suppressed()
                continue
            finally:
                if _eng_tok is not None:
                    clear_current_engine(_eng_tok)
            async with count_lock:
                processed += 1
                if (processed > 0 and processed % 20 == 0
                        and getattr(self, "_ai_reshuffle_enabled", True)):
                    try:
                        await self._ai_reshuffle_engines(processed)
                    except Exception:  # noqa: BLE001 - Enhanced item exceptions do not affect scanning
                        logger.debug("suppressed exception (ai reshuffle)")
                if processed - last_reported >= 10:
                    last_reported = processed
                    try:
                        stats = await self.get_rate_stats_cached()
                        model_stats = await self.get_model_stats_cached()
                        per_model = model_stats.get('per_model', {})
                        logger.info(
                            f"   📊 进度: {processed} 个任务 "
                            f"QPS: {stats['current_qps']:.1f}, "
                            f"发现: {len(self.findings) + len(self._pending_verify) + int(getattr(self, '_verify_inflight', 0) or 0)}"
                        )
                        if per_model:
                            logger.info(
                                f"   🔧 模型调用: "
                                f"{', '.join([f'{k}:{v}' for k, v in per_model.items()])}"
                            )
                    except Exception:  # noqa: BLE001 - per_model 用量展示失败可忽略，不影响任务结果
                        pass
            _ = result
    async def _sentinel_guard():
        """策略3：生产端封队 → 等队列 pending 连续稳定“空”两次 → 广播 sentinel。
        目的：
          - 防止"还有任务在执行，执行完会 retry 入队"时过早发 sentinel；
          - 连续 2 次（间隔 200ms）drained → 可安全认为不会再有新任务进来了。
        调度审计A（自愈）：is_drained 异常有界重试（连续5次失败即放弃等待，
        直接广播，避免 guard 空转）；finally 兜底广播 sentinel——哪怕中途崩溃，
        worker 也能收到 sentinel 正常退出，杜绝攻击阶段永久挂起。
        """
        try:
            stable = 0
            fail = 0
            _guard_start = time.monotonic()
            _MinObserve = 1.0
            while True:
                if queue_ended.is_set():
                    self._guard_early_exit = True
                    break
                try:
                    drained = await self.task_queue.is_drained()
                    fail = 0
                except Exception as _qd:  # noqa: BLE001 - drained 探测失败计数重试，容忍队列瞬时不可用
                    fail += 1
                    if fail >= 5:
                        break
                    await asyncio.sleep(0.2)
                    continue
                stable = (stable + 1) if drained else 0
                if stable >= 2 and time.monotonic() - _guard_start >= _MinObserve:
                    break
                await asyncio.sleep(0.2)
        finally:
            if not queue_ended.is_set():
                try:
                    await self.task_queue.mark_production_done(num_consumers=MAX_CONCURRENT)
                except Exception as _mp:  # noqa: BLE001 - 兑底广播 sentinel 失败仅告警，不阻断收尾
                    logger.warning(f"⛔ [sentinel] 兑底广播 sentinel 失败: {_mp}")
                queue_ended.set()
    # ============================================================
    # ============================================================
    # sqlmap 工具优先：**生产者**（URL 级跑一次）必须早于 worker 创建。
    # 晚了的话 worker 可能先取到 sqli 的 engine_check 任务，消费者查索引只能拿到 None
    # ⇒ "接线了但从未生效"（与 core/sqli_tool_first.py 记录的静默失效同形）。
    if settings.sqli_tool_first:
        try:
            from vulnclaw.core.sqli_tool_first import SqliToolBudget, prefetch_sqli_verdicts

            _sf_pairs = _check_only_global_pairs(self)
            _sf_max_urls = max(0, int(settings.sqli_tool_max_urls))
            if _sf_pairs and _sf_max_urls > 0 and get_tool_path("sqlmap") is not None:
                # 全局 URL 上限：check-only 参数池是所有注入族共享的，不截断就等于给
                # ssti/cmdi/nosql 的参数也各起一次 sqlmap（单次分钟级 ⇒ 墙钟直接爆）。
                _sf_keep = set(list(dict.fromkeys(u for u, _p in _sf_pairs))[:_sf_max_urls])
                _sf_pairs = [(u, p) for (u, p) in _sf_pairs if u in _sf_keep]
                _sf_deadline = getattr(self, "_attack_deadline_ts", None)
                _sf_remain = (max(0.0, float(_sf_deadline) - time.time())
                              if _sf_deadline is not None else float(settings.sqli_tool_budget_s))
                _sf_cap = float(min(float(settings.sqli_tool_budget_s), _sf_remain))
                _sf_stats = await prefetch_sqli_verdicts(
                    _sf_pairs,
                    budget=SqliToolBudget(
                        max_seconds_per_origin=float(settings.sqli_tool_budget_s),
                        max_urls_per_origin=max(1, _sf_max_urls),
                        max_runs_per_origin=max(1, _sf_max_urls),
                        per_url_timeout_s=min(60.0, float(settings.sqli_tool_budget_s)),
                    ),
                    deadline=time.monotonic() + _sf_cap,
                )
                logger.info(
                    "   💉 [sqlmap][tool-first] 预取完成: urls=%s/%s ok=%s unknown=%s elapsed=%ss reason=%s",
                    _sf_stats.get("urls_run"), _sf_stats.get("urls_considered"),
                    _sf_stats.get("runs_ok"), _sf_stats.get("runs_unknown"),
                    _sf_stats.get("elapsed_s"), _sf_stats.get("reason_hist") or {})
            elif _sf_pairs:
                logger.info("   💉 [sqlmap][tool-first] 跳过预取（无 sqlmap 可执行或上限为 0）")
        except Exception as _sf_exc:  # noqa: BLE001 - 预取失败只能降级为"未知"，绝不可中断攻击阶段
            logger.warning(f"   💉 [sqlmap][tool-first] 预取失败（本轮回落引擎）: {_sf_exc}")
    workers = [asyncio.create_task(_worker(i)) for i in range(MAX_CONCURRENT)]
    self._guard_early_exit = False
    guard = asyncio.create_task(_sentinel_guard())
    self._dbg_workers = {}

    async def _watchdog():
        """诊断 watchdog：每 30s 输出队列/worker 状态，用于定位静默挂起点。"""
        while True:
            await asyncio.sleep(settings.engine_bundle_cooldown_s)
            try:
                q = self.task_queue
                alive = sum(1 for w in workers if not w.done())
                if not queue_ended.is_set() and guard.done() and await q.is_drained():
                    await self.task_queue.mark_production_done(num_consumers=MAX_CONCURRENT)
                    queue_ended.set()
                    logger.warning(
                        "🚨 [watchdog][A修复] sentinel 守望者异常退出未广播，已兑底强制广播"
                    )
                _pick_ts = getattr(self, "_task_pick_ts", {}) or {}
                _now = time.time()
                _stale = sorted(
                    ((_tid, _now - _ts) for _tid, _ts in _pick_ts.items() if _now - _ts > 300),
                    key=lambda x: -x[1],
                )
                info = (
                    f"   👁 [watchdog] queue={len(q._queue)} pending={len(q._pending_tasks)} "
                    f"drained={await q.is_drained()} workers_alive={alive} "
                    f"workers={dict(getattr(self, '_dbg_workers', {}))}"
                )
                if _stale:
                    info += f" stale={_stale[0][1]:.0f}s:{_stale[0][0]}"
                    if _stale[0][1] > 600:
                        logger.warning(
                            f"   🚨 [D1.3] 任务滞留超过 600s: {_stale[0][0]}（回查其 engine/param）"
                        )
                    #: Scheduling audit K (self-healing): Force judgment failure and dequeue for lingering tasks
                    #: Otherwise, pending is always non-empty → is_drained() is always False → sentinel does not broadcast
                    #: Choice: Prefer to judge the stuck task as failed (subsequent retest possible) rather than halting the entire phase
                    _reaped = 0
                    for _tid, _age in _stale:
                        if _age <= 300:
                            continue
                        try:
                            await self.task_queue.complete_task(_tid, success=False)
                            _reaped += 1
                        except Exception:  # noqa: BLE001 - 滞留任务回收失败仅审计静默，继续回收下一条
                            audit_suppressed()
                        try:
                            self._task_pick_ts.pop(_tid, None)
                        except Exception:  # noqa: BLE001 - pick 时间戳清理失败仅审计静默
                            audit_suppressed()
                    if _reaped:
                        logger.warning(
                            f"   🧹 [D1.3] 强制回收 {_reaped} 个滞留任务(>300s)，"
                            f"解除 drained 阻塞"
                        )
                logger.info(info)
            except Exception as e:  # noqa: BLE001 - watchdog 主循环异常告警后继续，不终止看门狗
                logger.warning(f"   👁 [watchdog] 异常: {e}")

    watchdog = asyncio.create_task(_watchdog())

    async def _orphan_spy():
        """D1.1: 孤儿协程诊断——只报「长期存活」且不属于任何已知组的任务。

        口径修正（2026-09-16，真扫实证）：
        原实现把 ``asyncio.all_tasks()`` 里所有非 worker/guard 的任务都算作"泄漏"，
        但其中绝大多数是**正在工作的子任务** —— gather 出来的 bundle/engine 协程
        （定位点 phases_executor.py:799）、subprocess 的管道读取协程
        （subprocess.py:181）、aiohttp 内部任务等。实测同一靶场 fast 档扫描中该数值
        在 121~463 之间**波动并随收尾单调递减**（381→408→…→121），真泄漏不会回落
        —— 即旧口径报的是误报，还把真正的信号淹没在噪声里。

        真泄漏的判据是**长期存活**：改为按任务 id 记录首次观测时间，只有存活超过
        ``settings.orphan_task_age_s``（默认 180s）的才计入并告警；短命工作协程静默。
        同时清理已结束任务的记录，避免 ``_first_seen`` 随扫描无限增长。
        """
        _first_seen: Dict[int, float] = {}
        _loc_rounds: Dict[str, int] = {}
        _resident_locs: set = set()
        try:
            _age_limit = float(settings.orphan_task_age_s or 180)
        except (TypeError, ValueError):
            _age_limit = 180.0
        while True:
            await asyncio.sleep(settings.engine_backoff_sleep_s)
            try:
                managed = {id(t) for t in workers} | {id(guard), id(enforcer), id(watchdog)}
                leaks, alive_ids = _orphan_leak_locations(
                    [t for t in asyncio.all_tasks() if t is not asyncio.current_task()],
                    managed,
                    _first_seen,
                    time.monotonic(),
                    _age_limit,
                )
                for tid in [k for k in _first_seen if k not in alive_ids]:
                    _first_seen.pop(tid, None)
                if leaks:
                    for _l in leaks:
                        _key = _l.split("(age=")[0]
                        _loc_rounds[_key] = _loc_rounds.get(_key, 0) + 1
                        if _loc_rounds[_key] >= 3 and _key not in _resident_locs:
                            _resident_locs.add(_key)
                            logger.info(
                                f"   👁 [D1.1] 定位 {_key} 连续 {_loc_rounds[_key]} 轮存在，"
                                f"归类为长驻协程（后续静默，不再计入泄漏）"
                            )
                    _fresh = [lk for lk in leaks if lk.split("(age=")[0] not in _resident_locs]
                    if _fresh:
                        logger.warning(
                            f"   👁 [D1.1] 孤儿协程泄漏 {len(_fresh)} 个"
                            f"（存活>{_age_limit:.0f}s，持续存在则需排查）: {_fresh[:5]}"
                        )
            except Exception as _s:  # noqa: BLE001
                logger.debug(f"   👁 [D1.1] spy 异常: {_s}")

    spy = asyncio.create_task(_orphan_spy())

    async def _deadline_enforcer():
        """预算耗尽时清空未执行任务并通知 worker 收尾。

        SP21.2：清空前先保留动态补测任务（param_mining / live:*），给宽限窗口
        执行完，避免固定墙钟误杀阶段中后期入队的补测任务（真扫观察项收口）；
        无受保护任务时行为与旧版完全一致（零回归）。
        """
        # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
        #: Only retain the old timing closure path when SCAN_DRAIN_HARD_CAP_S>0 is explicitly configured
        _drain_pure = (bool(settings.scan_completeness_mode)
                       and float(settings.scan_drain_hard_cap_s or 0) <= 0)
        if _drain_pure:
            logger.info("   [deadline] attack enforcer: 纯 drain 模式，不丢弃未执行任务")
            return
        # Round64: deadline 清队前先跑中途换阵——degraded host 的降级引擎族任务
        # 按 AI 复评记账出队（dropped），剩余任务才被判败清空；否则清队抢先吃掉
        # pending，drain 补跑轮的换阵块永不进入（Round63 定性）。
        try:
            _mw_pre = await self._midwave_cull()
            if _mw_pre:
                logger.warning(f"   [EnginePlan] deadline 前置换阵：出队 {_mw_pre} 个降级引擎族任务")
        except Exception as _mw_pre_exc:  # noqa: BLE001 - 换阵失败照常清队
            logger.debug(f"[EnginePlan] 前置换阵失败（照常清队）: {_mw_pre_exc}")
        # END Round64
        await asyncio.sleep(attack_budget)
        try:
            grace = float(settings.attack_dynamic_grace_s)
            n = await self.task_queue.fail_all_pending(
                reason=f"attack 预算 {attack_budget:.0f}s 耗尽", protect=True
            )
            protected = await self.task_queue.protected_pending_count()
            if protected:
                logger.warning(
                    f"   [deadline] 保留 {protected} 个动态补测任务, 宽限 {grace:.0f}s 内执行"
                )
                _g_until = time.time() + grace
                while time.time() < _g_until:
                    _full = await self.task_queue.get_next_full()
                    if _full is None:
                        await asyncio.sleep(0.2)
                        continue
                    _g_id, _g_task = _full
                    if isinstance(_g_task, dict) and _g_task.get("__done_sentinel__") is True:
                        continue
                    self._dbg_workers[9999] = f"grace:{_g_id}"
                    _g_tok = None
                    try:
                        _g_tok = set_current_engine(
                            str(_g_task.get("engine") or "")
                            if isinstance(_g_task, dict) else ""
                        )
                        await self._run_one_task(_g_task, _g_id, execute_semaphore)
                    except asyncio.CancelledError:
                        raise
                    except Exception as _ge:  # noqa: BLE001
                        logger.warning(f"   [grace] 补测任务异常 {_g_id}: {_ge}")
                        try:
                            await self.task_queue.complete_task(_g_id, success=False)
                        except Exception:  # noqa: BLE001
                            audit_suppressed()
                    finally:
                        if _g_tok is not None:
                            clear_current_engine(_g_tok)
                n += await self.task_queue.fail_all_pending(
                    reason=f"宽限 {grace:.0f}s 结束", protect=False
                )
            queue_ended.set()
            logger.warning(
                f"   [deadline] attack 预算 {attack_budget:.0f}s 耗尽: "
                f"清空 {n} 个未执行任务, 已产出 finding={len(self.findings) + len(self._pending_verify)}"
            )
        except Exception as e:  # noqa: BLE001
            logger.warning(f"   [deadline] enforcer 异常: {e}")

    enforcer = asyncio.create_task(_deadline_enforcer())
    try:
        await guard
        # Normal path guard only breaks when drained; always False here, no regression; abnormal termination
        try:
            if getattr(self, "_guard_early_exit", False) and not await self.task_queue.is_drained():
                await self.task_queue.fail_all_pending(
                    reason="attack 收口: reap orphan pending after guard",
                    protect=False,
                )
        except Exception:  # noqa: BLE001 - Failure to close properly can cause attack phase to crash
            logger.debug("suppressed exception (orphan pending reap)")
        await asyncio.gather(*workers, return_exceptions=True)
    except Exception:  # noqa: BLE001
        for t in workers + [guard, watchdog, spy]:
            if not t.done():
                t.cancel()
        await asyncio.gather(*workers, guard, watchdog, spy, return_exceptions=True)
        raise
    finally:
        watchdog.cancel()
        enforcer.cancel()
        spy.cancel()
    logger.info(f"   Execution complete: {processed} tasks")


async def _run_one_task(self, task: Dict, task_id: str, semaphore: asyncio.Semaphore):
    """单任务完整生命周期（模型选择 → 限流 → 执行），整体受超时约束。

    第3次修复：
    1. 模型选择/限流等待原先在 wait_for 作用域之外，500错误风暴下降级 QPS 1.5
       时 acquire 可无限阻塞（task_1 卡 9 分钟的根因）—— 现全部纳入超时。
    2. 超时上限取 min(240s, attack 剩余预算)，保证 attack 节点墙钟时间可控。
    3. 超时/异常一律判败出队，不再 requeue（240s x 3 重试 = 960s 是耗时失控主因）。
    """
    # R17c：新一次派发先清掉上一轮熔断挂起标记（同一 task dict 会被 requeue 再次使用）
    try:
        task.pop("_breaker_requeued", None)
    except Exception:  # noqa: BLE001 - 标记清理失败不影响执行
        pass
    # ② Retaining exemptions is actually **harmful**: what if the target of a sample task is mistakenly filled with an http(s) URL
    if settings.engine_target_scope_enforce:
        allowed, reason = _engine_task_target_allowed(self, task)
        if not allowed:
            # 2026-10-06 P0: Must have **visible count** for exclusion, cannot be silently discarded.
            try:
                self._d2_dropped = getattr(self, "_d2_dropped", 0) + 1
                self._d2_dropped_hosts = dict(getattr(self, "_d2_dropped_hosts", {}))
                _h = _host_of(str(task.get("target", "") or ""))
                if _h:
                    self._d2_dropped_hosts[_h] = self._d2_dropped_hosts.get(_h, 0) + 1
            except Exception:  # noqa: BLE001 - Count never blocks the main process
                pass
            logger.warning(
                f"   [D2] 越界目标剔除（累计 {getattr(self, '_d2_dropped', 0)}）: "
                f"{task.get('engine', '?')}/"
                f"{task.get('param', '')} target={str(task.get('target', ''))[:120]} ({reason})"
            )
            _ledger_skipped(task_id, task, "d2_out_of_scope", "dispatch",
                            scope_reason=str(reason)[:300])
            if hasattr(self.task_queue, 'complete_task'):
                await self.task_queue.complete_task(task_id, success=False)
            return None
    # 2026-11-22 会话过期守门（backlog 首位）：host 已判会话过期 ⇒ 后续任务不再发请求
    # （发出去也是拿登录页判定 = 假疑似/假干净）。任务按 skipped 入账本，报告可统计
    # "N 个参数在会话过期后未测"。检测在 HTTP 层（_read_response），这里是消费点。
    try:
        from vulnclaw.core.session_watchdog import expired_hosts
        _expired = expired_hosts()
        _t_host = _host_of(str(task.get("target", "") or ""))
        if _t_host and _t_host in _expired:
            self._session_expired_skipped = getattr(self, "_session_expired_skipped", 0) + 1
            _ledger_skipped(task_id, task, "session_expired", "dispatch",
                            host=_t_host, suspicious=_expired[_t_host].get("suspicious"))
            logger.warning(
                f"   🔒 [会话过期] 停发 {task.get('engine', '?')}/{task.get('param', '')} "
                f"@{_t_host}（该 host 累计跳过 {self._session_expired_skipped}）"
            )
            if hasattr(self.task_queue, 'complete_task'):
                await self.task_queue.complete_task(task_id, success=True)
            return None
    except Exception:  # noqa: BLE001 - 看门狗故障不得影响派发主流程
        audit_suppressed()
    # 2026-12-06 WAF 哨兵守门：host 已判 degraded ⇒ 双轨处置——
    # ① P0 引擎照发（漏报防线，引擎有自己的 bypass 层），日志标注降级执行；
    # ② 非 P0 引擎且证据占比 >= 50% ⇒ 按 skipped 入账（waf_deferred），
    #    避免硬闯只产出 403 噪音与请求浪费。sentinel 120s 无新证据自动恢复，
    #    后续轮次引擎自然回归（defer 是本轮收敛，不是永久砍除）。
    try:
        from vulnclaw.core.waf_sentinel import degraded_hosts as _waf_degraded
        _waf_deg = _waf_degraded()
        _waf_t_host = _host_of(str(task.get("target", "") or ""))
        if _waf_t_host and _waf_t_host in _waf_deg:
            _waf_engine = str(task.get("engine", "") or "")
            _waf_ratio = float(_waf_deg[_waf_t_host].get("ratio") or 0.0)
            from vulnclaw.core.scan_profiles import PRIORITY_P0 as _P0_FROZEN
            if _waf_ratio >= 0.5 and _waf_engine not in _P0_FROZEN:
                self._waf_deferred = getattr(self, "_waf_deferred", 0) + 1
                _ledger_skipped(task_id, task, "waf_deferred", "dispatch",
                                host=_waf_t_host, ratio=round(_waf_ratio, 2))
                logger.warning(
                    f"   🛡️ [WAF哨兵] 延后非P0 {_waf_engine}/{task.get('param', '')} "
                    f"@{_waf_t_host}（ratio={_waf_ratio:.2f}，累计延后 {self._waf_deferred}；恢复后自动回归）"
                )
                if hasattr(self.task_queue, 'complete_task'):
                    await self.task_queue.complete_task(task_id, success=True)
                return None
            self._waf_degraded_dispatched = getattr(self, "_waf_degraded_dispatched", 0) + 1
            logger.warning(
                f"   🛡️ [WAF哨兵] 降级执行 {task.get('engine', '?')}/{task.get('param', '')} "
                f"@{_waf_t_host}（证据 ratio={_waf_deg[_waf_t_host].get('ratio')}，累计 {self._waf_degraded_dispatched}）"
            )
    except Exception:  # noqa: BLE001 - 哨兵故障不得影响派发主流程
        audit_suppressed()
    _ai_bl = getattr(self, "_ai_engine_blacklist", set())
    if task.get("engine", "") in _ai_bl:
        _ledger_skipped(task_id, task, "ai_engine_blacklist", "dispatch",
                        engine_blacklisted=str(task.get("engine") or ""))
        if hasattr(self.task_queue, 'complete_task'):
            await self.task_queue.complete_task(task_id, success=True)
        return None
    _ins_ctx = settings.instruction_context
    if _ins_ctx:
        _tgt = str(task.get("target", ""))
        if _ins_ctx.exclude and any(_k in _tgt for _k in _ins_ctx.exclude):
            logger.info(f"   ⏭️ [SP27] 指令排除命中，跳过任务: {_tgt}")
            # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
            _hit_key = next((_x for _x in _ins_ctx.exclude if _x in _tgt), "")
            _ledger_skipped(task_id, task, "sp27_excluded", "instruction",
                            matched_key=str(_hit_key), target=_tgt[:200])
            if hasattr(self.task_queue, 'complete_task'):
                await self.task_queue.complete_task(task_id, success=True)
            return None
        if _ins_ctx.focus and any(_k in _tgt for _k in _ins_ctx.focus):
            task["payload_limit"] = max(int(task.get("payload_limit", 5)), 12)
    deadline_ts = getattr(self, "_attack_deadline_ts", None)
    _is_dynamic = is_protected_task(task)
    if deadline_ts is not None:
        budget = deadline_ts - time.time()
        if budget <= 0 and not _is_dynamic:
            logger.warning(f"   [deadline] 预算已耗尽，任务直接判败出队: {task_id}")
            # 2026-10-24 Ledger: Not executed ≠ Failed. This task never entered _lifecycle (no started)
            # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
            _ledger_skipped(task_id, task, "deadline_exhausted", "deadline",
                            budget_s=round(float(budget), 1))
            if hasattr(self.task_queue, 'complete_task'):
                await self.task_queue.complete_task(task_id, success=False)
            return None
        _task_cap = float(settings.engine_task_timeout_s or 90)
        _task_cap_max = float(settings.engine_task_timeout_max_s or 240)
        _pending_tasks = 0
        try:
            _pending_tasks = int(self.task_queue.pending_count())
        except Exception:  # noqa: BLE001
            _pending_tasks = 0
        if (bool(settings.scan_completeness_mode)
                and budget > 0 and _pending_tasks > 0):
            _task_cap = max(_task_cap, min(_task_cap_max, (budget / float(_pending_tasks)) * 3.0))
        if budget > 0:
            timeout = max(10.0, min(_task_cap, budget))
            # 2026-09-22 (Full process troubleshooting and repair 1a): engine_bundle overall timeout is scaled by the number of engines
            # Actual 305/1010 (30%) timeout tasks are all bundles (log engine=unknown): multiple engines in the bundle
            if task.get("type") == "engine_bundle":
                _bn = max(1, len(task.get("engines") or []) or 1)
                # _SLOW_ENGINE_BUDGET_MULT) ⇒ Outer task-level timeout must be scaled synchronously, otherwise
                _slow_engines = [str(_e) for _e in (task.get("engines") or [])]
                _slow_mult_task = max(
                    [_SLOW_ENGINE_BUDGET_MULT.get(_e, 1.0) for _e in _slow_engines] or [1.0]
                )
                timeout = max(10.0, min(_task_cap * _bn * _slow_mult_task, budget, _task_cap_max))
                # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
        else:
            grace = float(settings.attack_dynamic_grace_s)
            timeout = max(10.0, min(60.0, grace))
            if task.get("type") == "engine_bundle":
                timeout = min(timeout * max(1, len(task.get("engines") or []) or 1), 300.0, _task_cap_max)
    else:
        timeout = float(settings.engine_task_timeout_max_s or 240)

    # =======================================================================
    # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
    # Clamp the lower limit to break through「Outer >= Inner + Margin」and the engine as a last resort (9s) to break through the inner layer
    # =======================================================================
    if task.get("type") == "engine_bundle":
        _min_outer = min_executable_bundle_outer_s()
        if timeout < _min_outer:
            if _is_dynamic:
                timeout = _min_outer
            else:
                logger.warning(
                    "   [deadline] bundle 外层墙钟 %.1fs 低于最小可运行值 %.1fs，"
                    "预算不足直接判败出队（避免超时倒挂）: %s",
                    float(timeout), _min_outer, task_id)
                _ledger_skipped(task_id, task, "deadline_exhausted", "deadline",
                                budget_s=round(float(timeout), 1),
                                required_outer_s=_min_outer)
                if hasattr(self.task_queue, 'complete_task'):
                    await self.task_queue.complete_task(task_id, success=False)
                return None
        task["_bundle_outer_timeout_s"] = float(timeout)

    async def _lifecycle():
        ledger_emit("started", task_id=task_id,
                    engine=task.get("engine") or task.get("type"),
                    target=str(task.get("target") or task.get("url") or ""),
                    param=str(task.get("param") or ""),
                    source="phases_executor",
                    detail={"kind": str(task.get("type") or "task"),
                            "timeout_s": round(float(timeout), 1)})
        model = await asyncio.wait_for(self._get_next_model(), timeout=settings.subprocess_timeout)
        await self.rate_limiter.acquire(model)
        async with semaphore:
            return await self._safe_execute_task(task)

    try:
        result = await asyncio.wait_for(_lifecycle(), timeout=timeout)
        # R17c：熔断挂回队列的任务尚未消费 —— retry_task 已把它重新入堆（retry_count 已 +1），
        # 这里不得 complete_task(success=True)（否则任务被标记完成又被放回堆，下次 get_next 直接 drop）。
        if hasattr(self.task_queue, 'complete_task') and not task.get("_breaker_requeued"):
            await self.task_queue.complete_task(task_id, success=True)
        self._task_pick_ts.pop(task_id, None)
        return result
    except asyncio.CancelledError:
        # 2026-10-25 P0-2: Must explicitly record in the ledger, otherwise the「cancelled task」is invisible in the ledger.
        # Note: Do not mix with deadline_exhausted — that is "Never executed (no started)".
        try:
            ledger_emit("skipped", task_id=task_id,
                        engine=task.get("engine") or task.get("type"),
                        target=task.get("url") or task.get("target"),
                        param=task.get("param"),
                        source="phases_executor",
                        detail={"kind": "task_cancelled", "reason": "cancelled",
                                "also_completed": True})
        except Exception:  # noqa: BLE001 - Ledger failure must not affect cancellation semantics
            pass
        logger.debug(f"   [cancel] 任务被取消: {task_id}")
        if hasattr(self.task_queue, 'complete_task') and not task.get("_breaker_requeued"):
            await self.task_queue.complete_task(task_id, success=False)
        self._task_pick_ts.pop(task_id, None)
        raise
    except asyncio.TimeoutError:
        # D8: Budget/wall clock timeout must not write sticky tombstones (otherwise insufficient budget is solidified into engine unavailability).
        self._sticky_mark_failed(task, reason="task_timeout")
        # 2026-10-24 Ledger: Task-level timeout = Task not completed (here holding the real task_id parameter).
        ledger_emit("failed", task_id=task_id, engine=task.get("engine") or task.get("type"),
                    target=task.get("url") or task.get("target"), param=task.get("param"),
                    source="phases_executor",
                    detail={"kind": "task_timeout", "timeout_s": round(timeout, 1)})
        logger.warning(
            f"   [timeout] 任务执行超时 ({timeout:.0f}s), 判失败出队(不重试): "
            f"{task.get('engine', 'unknown')}/{task.get('param', '')}"
        )
        if hasattr(self.task_queue, 'complete_task') and not task.get("_breaker_requeued"):
            await self.task_queue.complete_task(task_id, success=False)
        self._task_pick_ts.pop(task_id, None)
        return None
    except Exception as e:  # noqa: BLE001
        self._sticky_mark_failed(task)
        ledger_emit("failed", task_id=task_id, engine=task.get("engine") or task.get("type"),
                    target=task.get("url") or task.get("target"), param=task.get("param"),
                    source="phases_executor",
                    detail={"kind": "task_error", "error": str(e)[:200]})
        logger.warning(f"   [error] 任务异常: {task.get('engine', 'unknown')}/{task.get('param', '')} - {e}")
        if hasattr(self.task_queue, 'complete_task') and not task.get("_breaker_requeued"):
            await self.task_queue.complete_task(task_id, success=False)
        self._task_pick_ts.pop(task_id, None)
        return None
async def _execute_task(self, task: Dict) -> Optional[Dict]:
    task_type = task.get("type", "engine_check")
    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    try:
        from vulnclaw.ai.orchestration.scheduling_autonomy import (
            SchedulingTier,
            classify_task_autonomy,
        )
        from vulnclaw.core.settings import settings as _sa_settings
        # ⚠️ Direct attribute access (ratchet guard prohibits adding `getattr(settings, "x", default)`).
        _decision = classify_task_autonomy(
            task, tier=str(_sa_settings.scheduling_tier or "deterministic"))
        _bucket = getattr(self, "_autonomy_decisions", None)
        if _bucket is None:
            _bucket = []
            self._autonomy_decisions = _bucket
        _bucket.append(_decision)
        try:
            from vulnclaw.ai.orchestration.scheduling_autonomy import log_autonomy_decision
            log_autonomy_decision(_decision, task)
        except Exception:
            pass
    except Exception:  # noqa: BLE001 - Observation failure must not block dispatch
        audit_suppressed()
    if task_type == "global_scan":
        return await self._execute_global_scan(task)
    elif task_type == "artifact_scan":
        return await self._execute_artifact_scan(task)
    elif task_type == "engine_bundle":
        # Only warnings, no 'bundle failure' events found in the ledger. Here, the exception is re-thrown as is.
        try:
            return await self._execute_engine_bundle(task)
        except Exception as _be_exc:  # noqa: BLE001
            ledger_emit("failed", task_id=_tid(task), engine="bundle",
                        target=task.get("url") or task.get("target"), param=task.get("param"),
                        source="phases_executor",
                        detail={"kind": "bundle", "error": str(_be_exc)[:200]})
            raise
    elif task_type == "batch":
        return await self._execute_batch(task)
    elif task_type in ("engine_check", "api_check"):
        return await self._execute_engine_check(task)
    elif task_type == "cve_scan":
        return await _execute_cve_scan(self, task)
    elif task_type in {"stateful_flow", "multi_identity_compare", "openapi_spec_check"}:
        # 2026-12-01 P2-3③: 显式登记。这三个任务类型当前全仓无生产者（防御性分支），
        # 故意保留不删：phase-2 任务生成器落地时此分支即自动生效。
        logger.warning(
            "phase-2 任务类型无生产者（设计预留）: %s —— 按防御性分支跳过不执行",
            task_type,
        )
        return None
    else:
        logger.warning("Unknown task type: %s", task_type)
        # Known risk (reported to parent agent): _execute_task is called by _lifecycle ⇒ this task is executed.
        ledger_emit("skipped", task_id=_tid(task),
                    engine=task_type,
                    target=task.get("url") or task.get("target"), param=task.get("param"),
                    source="phases_executor",
                    detail={"reason": "unknown_task_type", "kind": "dispatch",
                            "also_completed": True})
        return None


async def _execute_batch(self, task: Dict) -> Optional[List[Dict]]:
    """P1-4: 批量任务——子任务规则引擎并行跑，合并为一次 AI 判定，结果回写。

    子任务为 engine_check（同参数多引擎）；先并行执行规则引擎收集响应片段，
    再组装成批量 Prompt 一次 AI 判定，确认项直接记录为 finding。
    """
    from vulnclaw.ai.orchestration.batch_processor import BatchProcessor
    bp = self.batch_processor
    if bp is None:
        bp = BatchProcessor(max_batch_size=settings.ai_batch_size)
        self.batch_processor = bp
    subtasks = task.get("tasks", [])
    if not subtasks:
        return None

    async def _run_one(sub: Dict):
        try:
            _sub = dict(sub, _no_breaker_requeue=True) if isinstance(sub, dict) else sub
            res = await self._execute_engine_check(_sub)
            if isinstance(res, dict):
                return {**sub, "response_snippet": str(res.get("evidence", ""))[:300]}
            return sub
        except Exception as e:  # noqa: BLE001
            logger.warning(f"   [batch] 子任务执行失败: {e}")
            return sub

    enriched = await asyncio.gather(*(_run_one(s) for s in subtasks), return_exceptions=True)
    batch = {
        **task,
        "tasks": [e if isinstance(e, dict) else s for e, s in zip(enriched, subtasks)],
    }
    prompt = bp.generate_batch_prompt(batch)
    try:
        raw = await self._ask_ai(prompt, compress=True, task_type="verify")
    except Exception as e:  # noqa: BLE001
        logger.warning(f"   [batch] AI 判定失败，保留规则结果: {e}")
        return None
    verdicts = bp.parse_batch_response(raw, batch)
    confirmed = []
    for v in verdicts:
        if v.get("has_vuln"):
            sub = v.get("task", {}) or {}
            confirmed.append({
                "url": sub.get("target", self.target),
                "type": sub.get("engine", "batch"),
                "parameter": sub.get("param", ""),
                "severity": v.get("severity", "Medium"),
                "confidence": v.get("confidence", "低"),
                "evidence": v.get("evidence", ""),
                "ai_verdict": "真实漏洞",
                "bundle_engine": sub.get("engine", "batch"),
            })
    for f in confirmed:
        if self._dedup_key(f) not in self._seen_ut:
            self._add_finding(f)
            logger.info(f"   📦 [Batch] 确认: {f.get('type')} @ {f.get('parameter')}")
    return confirmed or None


def _orphan_leak_locations(tasks, managed_ids, first_seen, now, age_limit):
    """D1.1 纯函数：挑出「存活超过 age_limit」的孤儿协程，返回 (定位串列表, 本轮存活 id 集合)。

    抽成纯函数是为了可测（原逻辑埋在 `_run_task_loop` 的异步闭包里无法单测）。
    判据：真泄漏 = 长期存活；短命工作协程（gather 出来的引擎子协程、subprocess
    管道读取协程等）随扫描阶段起落，属正常，不得计入。
    `first_seen` 由调用方持有并在采样间复用；返回的 alive_ids 供调用方回收记录。
    """
    leaks = []
    alive_ids = set()
    for t in tasks:
        try:
            if t.done():
                continue
        except Exception:  # noqa: BLE001
            continue
        tid = id(t)
        if tid in managed_ids:
            continue
        alive_ids.add(tid)
        age = now - first_seen.setdefault(tid, now)
        if age < age_limit:
            continue
        try:
            f = t.get_coro().cr_frame
            loc = f"{f.f_code.co_filename.split(chr(92))[-1]}:{f.f_lineno}" if f else "?"
        except Exception:  # noqa: BLE001
            loc = "?"
        leaks.append(f"{loc}(age={age:.0f}s)")
    return leaks, alive_ids


def _safe_parse_bundle_json(raw_response: str) -> List[Dict[str, Any]]:
    """Parse a batch verdict response with JSON, literal, and regex fallbacks."""
    text = raw_response.strip()
    candidates = [text]
    match = re.search(r"\[[\s\S]*\]", text)
    if match:
        candidates.append(match.group(0))
    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, list):
                return [item for item in parsed if isinstance(item, dict)]
            if isinstance(parsed, dict):
                return [parsed]
        except (json.JSONDecodeError, TypeError):
            audit_suppressed()
        try:
            parsed = ast.literal_eval(candidate)
            if isinstance(parsed, list):
                return [item for item in parsed if isinstance(item, dict)]
            if isinstance(parsed, dict):
                return [parsed]
        except (ValueError, SyntaxError, TypeError):
            audit_suppressed()
    results = []
    pattern = re.compile(
        r"(?:index|idx|\"index\"|'index')\s*[:=]\s*(\d+).*?"
        r"(?:has_vuln|\"has_vuln\"|'has_vuln')\s*[:=]\s*(true|false).*?"
        r"(?:confidence|\"confidence\"|'confidence')\s*[:=]\s*[\"']?([^,}\"']+)",
        re.IGNORECASE | re.DOTALL,
    )
    for item in pattern.finditer(text):
        results.append({
            "index": int(item.group(1)),
            "has_vuln": item.group(2).lower() == "true",
            "confidence": item.group(3).strip(),
            "evidence": "",
        })
    return results
# note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
# (sqli 71s avg, ssti 44s, cmdi 21s, deser 18s) compared to R22's child timeout distribution, rounding to the nearest multiple.
_SLOW_ENGINE_BUDGET_MULT: Dict[str, float] = {
    "sqli": 3.0,
    "ssti": 3.0,               # R20 44s avg / R22 10 times / R23 ssti child timeout 1 time
    "cmdi": 1.5,
    "deserialization": 1.5,
    "dotnet_deserialization": 1.5,
    "fastjson_deserialization": 1.5,
    "nosql": 1.5,
    "struts2_ognl": 1.5,
    "ssrf": 1.5,
    "lfi": 1.5,
    "xxe": 1.5,
    # R146: log4shell 做 JNDI 延时侧信道探测（基线中位数采样 + 多 payload
    # 逐参数外连等待），R142 coverage 实测 /search 38s bundle 内层被 clamp 后
    # timeout（findings=0 非噪声）。给 1.5 档与 xxe/lfi 同级。
    "log4shell": 1.5,
    # 2026-11-17: the POST form chain does N pages x M fields x probes with
    # state-token round trips; 90s starved it inside the coverage bundle.
    "form_post_probe": 2.0,
    "form_stored_xss": 2.0,
}
#: The outer bundle wall clock must leave out a **must** margin relative to the inner single-engine budget (seconds).
#: Why must there be a positive margin (reviewed on 2026-11-07, three types of accidents):
#: 'task_timeout' (:1051), but R22's expected [Bundle] child timeout warnings do not appear at all.
#: The behavior and fix are identical (R22's 'slow engine only wastes itself, others retain results' is completely ineffective).
#: (not raising the outer limit), preserving the existing 'single package cannot exceed stage budget' limit semantics
_BUNDLE_OUTER_MARGIN_S = 10.0
#: Inner single-engine budget lower limit (seconds): the margin deduction must not push the sub-budget to an incomplete probe.
_BUNDLE_INNER_FLOOR_S = 10.0


def min_executable_bundle_outer_s() -> float:
    """bundle 外层墙钟的**最小可运行值** —— 唯一计算点。

    = 外层余量 + 内层下限（= 20s）。低于此值时 clamp 的内层下限会击穿
    「外层 >= 内层 + 余量」，且引擎兜底 wait_for（下限 9s = 1s + grace 8s）
    会顶穿内层 wait_for ⇒ 必然反复超时。三条外层分支与 bundle 使用侧一律以
    本函数为准，禁止再各写一份 margin + floor。
    """
    return _BUNDLE_OUTER_MARGIN_S + _BUNDLE_INNER_FLOOR_S


def bundle_inner_budget_s(engines: Any, base_s: Optional[float] = None) -> float:
    """**内层单引擎 wait_for 预算的唯一计算点**（禁止第二份公式）。

    内层预算 = 基础单引擎预算 × 该 bundle 内最慢引擎的倍率。
    """
    base = float(settings.engine_task_timeout_s if base_s is None else base_s)
    _mult = max(
        [_SLOW_ENGINE_BUDGET_MULT.get(str(_e), 1.0) for _e in (engines or [])] or [1.0]
    )
    return base * _mult


def clamp_bundle_inner_budget(per_engine: float, outer_s: Any,
                              margin_s: float = _BUNDLE_OUTER_MARGIN_S) -> float:
    """把内层预算压进外层墙钟之内：**保证 外层 >= 内层 + margin**。

    outer_s 为 None（未被外层调度包裹，如测试直接调 _execute_engine_bundle）⇒ 原样返回，
    保持该入口既有语义不变。
    """
    if outer_s is None:
        return float(per_engine)
    try:
        outer = float(outer_s)
    except (TypeError, ValueError):
        return float(per_engine)
    if outer <= 0:
        return float(per_engine)
    return max(_BUNDLE_INNER_FLOOR_S, min(float(per_engine), outer - float(margin_s)))


#: (Triggered only when the engine completely ignores the deadline and crashes). In the bundle scenario, these 8s must be reserved from the **inner budget**,
#: otherwise the engine's bottom-line limit will pierce through the inner wait_for of the bundle —— both reaching the point at the same time, the outer one cuts gather first,
#: The behavior is identical to the 'inner layer never reachable' incident recorded at _BUNDLE_OUTER_MARGIN_S.
_ENGINE_FALLBACK_GRACE_S = 8.0

#: bundle 内工具优先切片登记（2026-11-22 缺口修复）：
#:
#: 历史：引擎的工具接入点全部长在 scan()（_tool_first / _apply_tool_backing），
#: 而 engine_bundle 走参数级入口 _execute_engine_check → engine.check，
#: 恰好绕过 scan 里的工具判定 —— 工具在这台主机上的命中结论对 bundle 内执行的同名
#: 引擎不可见（与 core/sqli_tool_first.py 记录的"接线了但从未生效"同形）。
#: 这里按引擎名登记 check 路径的工具切片，与各引擎 scan 侧声明一一对应
#: （middleware_exposure_engines.NacosExposureEngine：
#:   nuclei_template_ids=("nacos-authentication-bypass",) +
#:   nuclei_required_slices=("http/misconfiguration",)）。
#: 其余引擎的 scan 侧声明不在此登记：
#:   · check 是主判据但库内无"同事实同通道"模板的，等模板对齐再逐个登记
#:     （错登记 = 假覆盖 = 静默漏报）；
#:   · 仅实现 check 的引擎，本修复不改变其语义。
_BUNDLE_TOOL_SLICES = {
    # nacos_exposure（middleware_exposure_engines.NacosExposureEngine）：
    #   nuclei_template_ids=("nacos-authentication-bypass",) +
    #   nuclei_required_slices=("http/misconfiguration",)
    "nacos_exposure": {
        "tool": "nuclei",
        "template_any": ("nacos-authentication-bypass",),
        "require_slices": ("http/misconfiguration",),
        "slice_name": "nacos_exposure",
    },
    # swagger_api_doc（logic_leak_engines_2.SwaggerApiDocEngine）：
    #   nuclei_template_substrings=("swagger","openapi","api-docs") +
    #   nuclei_required_slices=("http/exposures",)
    "swagger_api_doc": {
        "tool": "nuclei",
        "template_substrings": ("swagger", "openapi", "api-docs"),
        "require_slices": ("http/exposures",),
        "slice_name": "swagger_api_doc",
    },
}
#: 旧名保留（外部引用/历史测试可能引用）
_NACOS_TOOL_SLICE = _BUNDLE_TOOL_SLICES["nacos_exposure"]


def engine_inner_budget_s(engine_name: str, base_s: Optional[float] = None,
                          outer_s: Any = None) -> float:
    """引擎自身预算（引擎 deadline 的计算基数）—— **唯一计算点**。

    无 bundle 外层（直接调 _execute_engine_check）⇒ 基础预算（90s），保持既有语义
    （tests/test_sqli_deadline_budget.py:432 钉住的正是这一口径）。

    有外层 ⇒ 单引擎在 bundle 内的额度 = bundle_inner_budget_s([engine]) 压进外层之内，
    再**预留**兜底宽限，保证引擎兜底 wait_for 严格小于 bundle 的内层 wait_for。
    """
    base = float(settings.engine_task_timeout_s if base_s is None else base_s)
    if outer_s is None:
        return base
    try:
        outer = float(outer_s)
    except (TypeError, ValueError):
        return base
    if outer <= 0:
        return base
    per_engine = bundle_inner_budget_s([engine_name], base_s=base)
    clamped = clamp_bundle_inner_budget(per_engine, outer_s)
    return max(1.0, clamped - _ENGINE_FALLBACK_GRACE_S)


def _react_funnel_bump(orch: Any, key: str, n: int = 1) -> None:
    """给 ReAct 漏斗计数器 +n（orchestrator._react_funnel）。

    为什么不用 orchestrator._funnel_bump：那是**另一个**字典（self._funnel，
    键为 engine_hits/queued_for_verify/...），且未知 kind 会被静默丢弃 ⇒
    candidates/dive_entered/agents_spawned/agent_reports/merged 永远打不上点
    （2026-11-08 实测：ReAct 漏斗终值恒 0，与"报告 candidates=0 而候选有 20 个"矛盾）。

    本函数是**模块级**函数（不是 self.X）⇒ 不触发 phase 绑定守卫。
    """
    funnel = getattr(orch, "_react_funnel", None)
    if not isinstance(funnel, dict):
        return
    cur = funnel.get(key)
    if not isinstance(cur, int) or isinstance(cur, bool):
        return
    funnel[key] = cur + int(n)


async def _execute_engine_bundle(self, task: Dict) -> Optional[Dict]:
    """Run bundled engine checks concurrently, then request one batch AI verdict.

    优化（建议 1）：3 个 top engine 不再串行调用，而是用 asyncio.gather 一起
    跑，单个 bundle 的规则执行时长从 sum(t_i) 降到 max(t_i)；同时为了不让
    一个参数同时发出 3×payload_limit 个 HTTP 请求打爆目标，再叠加一层
    bundle 内部小限流（默认 2），这样对 initial_qps=3 的弱目标也更友好。
    单个引擎异常不会让整个 bundle 失败，而是过滤后保留剩下的正常结果。
    """
    engines = task.get("engines", [])
    # 2026-09-24: Mode whitelist fuse —— historical multi-path (parameter rotation/spider/parameter mining/)
    _allow = engine_allowlist_for(self)
    if _allow is not None:
        _filtered = [e for e in engines if e in _allow]
        if len(_filtered) != len(engines):
            logger.debug(
                "   [模式] bundle 裁掉白名单外引擎: %s",
                sorted(set(engines) - set(_filtered)),
            )
        engines = _filtered
    if not engines:
        if not task.get("engines"):
            logger.error(
                "   [bundle] 任务缺 engines 键，判定未执行（不是'无漏洞'）: %s", str(task)[:200],
            )
            # 2026-10-24 Ledger: Failed tasks are downgraded to empty directly (the original implementation only logged logger.error).
            ledger_emit("skipped", task_id=_tid(task), engine="bundle",
                        target=task.get("url") or task.get("target"), param=task.get("param"),
                        source="phases_executor",
                        detail={"reason": "missing_engines", "kind": "bundle"})
        else:
            logger.warning("   [bundle] 白名单裁剪后引擎为空，任务未执行: %s", task.get("type"))
            ledger_emit("skipped", task_id=_tid(task), engine="bundle",
                        target=task.get("url") or task.get("target"), param=task.get("param"),
                        source="phases_executor",
                        detail={"reason": "whitelist_emptied", "kind": "bundle"})
        return None

    # See docs/records/incidents/2026-09-19-bundle-semaphore-global-limit.md —— the original implementation hard-coded 2 **and cached to the instance** ⇒ from '2 per bundle' to 'global scan limit 2', 526 child coroutines were stuck at one line below the semaphore acquisition, queue advancement only about 3 tasks/minute. Now configurable (`BUNDLE_ENGINE_CONCURRENCY`, default 4), maintaining 'global gate' semantics; HTTP is still subject to the secondary constraint of RPS global throttling.
    bundle_sem = getattr(self, "_bundle_engine_semaphore", None)
    if bundle_sem is None:
        _sem_limit = max(1, int(settings.bundle_engine_concurrency or 4))
        bundle_sem = asyncio.Semaphore(_sem_limit)
        self._bundle_engine_semaphore = bundle_sem

    # 2026-09-22 (Full process troubleshooting and repair 1b): Single-engine child timeout —— a slow engine can be killed in 429 throttling environment.
    # wait_for: A slow engine only wastes itself, others retain results (partial result semantics, consistent with the function's existing 'single engine exception',
    # This wait_for is unreachable, R22's 'slow engine only wastes itself, others retain results' is completely ineffective (see]
    # _BUNDLE_OUTER_MARGIN_S defines three types of accidents.
    # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
    # Function) => fail-closed judgment, never run out of timeout that must fail.
    _outer_raw = task.get("_bundle_outer_timeout_s")
    try:
        _outer_val = float(_outer_raw) if _outer_raw is not None else None
    except (TypeError, ValueError):
        _outer_val = None
    if _outer_val is not None and 0 < _outer_val < min_executable_bundle_outer_s():
        logger.warning(
            "   [Bundle] 外层墙钟 %.1fs 低于最小可运行值 %.1fs，fail-closed 跳过",
            _outer_val, min_executable_bundle_outer_s())
        ledger_emit("skipped", task_id=_tid(task), engine="bundle",
                    target=task.get("url") or task.get("target"), param=task.get("param"),
                    source="phases_executor",
                    detail={"reason": "deadline_exhausted", "kind": "bundle",
                            "outer_s": round(_outer_val, 1),
                            "required_outer_s": min_executable_bundle_outer_s()})
        return None
    _per_engine = clamp_bundle_inner_budget(
        bundle_inner_budget_s(engines), task.get("_bundle_outer_timeout_s"))

    async def _run_one(engine_name: str):
        # 2026-10-22 (bundle_sem lock timing leak): wait_for must cover semaphore acquisition.
        # Semaphore(4), coroutines at the end of the queue hang on the lock acquisition line, 90s sub-timeout **never starts**;
        # The engine that gets the lock returns normally within 84.5s ⇒ 0 'Bundle sub-timeout' warnings, whole gather
        # Now waiting for the lock is counted in the same _per_engine budget: if the lock cannot be obtained, the engine is judged to have a sub-timeout, and the results of the other engines are retained.
        _inner_deadline = time.monotonic() + _per_engine
        try:
            return await asyncio.wait_for(
                _one_locked(engine_name, _inner_deadline), timeout=_per_engine)
        except asyncio.TimeoutError:
            logger.warning(
                "   ⏱ [Bundle] 引擎 %s 子超时（%.0fs），跳过该引擎（其余引擎结果保留）",
                engine_name,
                _per_engine,
            )
            # 2026-10-24 Ledger: single-engine sub-timeout previously only left a warning, no such thing in the ledger.
            ledger_emit("skipped", task_id=_tid(task), engine=engine_name,
                        target=task.get("url") or task.get("target"), param=task.get("param"),
                        source="phases_executor",
                        detail={"reason": "engine_timeout", "kind": "bundle",
                                "per_engine_s": round(_per_engine, 1)})
            return None
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "   ⚠️ Bundle 引擎 %s 异常（已跳过，不影响其它引擎）: %s",
                engine_name,
                exc,
            )
            ledger_emit("skipped", task_id=_tid(task), engine=engine_name,
                        target=task.get("url") or task.get("target"), param=task.get("param"),
                        source="phases_executor",
                        detail={"reason": "engine_error", "kind": "bundle",
                                "error": str(exc)[:200]})
            return None

    # Rectification list item 3: explicitly recycle all _run_one sub-coroutines when the outer layer is cancelled (full sweep interrupted/scheduled timeout),
    # Preventing sub-tasks from accumulating into orphaned coroutines in the 'cancelling' state. Only cancel and recycle, no hard timeout,

    _breaker_requeue_state: Dict[str, Any] = {"done": False, "ok": False}

    async def _one_locked(engine_name: str, inner_deadline: float) -> Optional[Dict]:
        async with bundle_sem:
            _sub_task = {
                **task,
                "type": "engine_check",
                "engine": engine_name,
                "_bundle_inner_deadline_ts": float(inner_deadline),
                # R17c：同 bundle 的多个子引擎共享同一 requeue 状态，避免对同一 task_id 重复 retry_task
                "_breaker_requeue_state": _breaker_requeue_state,
            }
            _sub_res = await self._execute_engine_check(_sub_task)
            if _sub_task.get("_breaker_requeued") or _breaker_requeue_state.get("ok"):
                task["_breaker_requeued"] = True
            return _sub_res

    gather_task = asyncio.gather(*(_run_one(name) for name in engines), return_exceptions=False)
    try:
        results = await gather_task
    except asyncio.CancelledError:
        gather_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await gather_task
        raise
    if task.get("_breaker_requeued"):
        # R17c：有子引擎撞上熔断并已把本任务挂回队列 ⇒ 不产出半截 bundle 结论，也不消费任务
        return None
    local_results = [
        {"engine": name, "result": result}
        for name, result in zip(engines, results)
        if isinstance(result, dict)
    ]
    if not local_results:
        # 2026-10-24 Ledger: all engine sub-results are swallowed by timeout/exception ⇒ the bundle is never considered to have occurred.
        ledger_emit("skipped", task_id=_tid(task), engine="bundle",
                    target=task.get("url") or task.get("target"), param=task.get("param"),
                    source="phases_executor",
                    detail={"reason": "all_engines_failed", "kind": "bundle",
                            "engines": [str(_e) for _e in engines]})
        return None
    _clip_max = int(settings.context_clip_max_chars)
    evidence = [
        {
            "index": index,
            "engine": item["engine"],
            "type": item["result"].get("type", item["engine"]),
            "evidence": str(item["result"].get("evidence", ""))[:_clip_max],
        }
        for index, item in enumerate(local_results)
    ]
    # T12: Close to the registry (bundle.verdict), retain verbatim, only change references.
    from vulnclaw.ai.prompt_registry import render_or_fallback as _rof

    prompt = _rof(
        "bundle.verdict",
        "请一次性判断以下多个引擎检测结果。只返回 JSON 数组，每项包含 "
        "index、has_vuln(true/false)、confidence、evidence。\n"
        "检测结果\n{results}",
        results=json.dumps(evidence, ensure_ascii=False, default=str),
    )
    # 2026-10-22 R20: During LLM downgrade period (circuit breaker/continuous failure/rate limiter high load), no bundle
    # drop. During the downgrade period, skip pre-check, all findings go through rules-only semantics (same as "AI judgment failure"
    # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
    _bundle_llm_ok = True
    try:
        _bundle_llm_ok = not bool(self._llm_degraded())
    except Exception:  # noqa: BLE001
        _bundle_llm_ok = True
    if not _bundle_llm_ok:
        logger.warning("   ⚠️ LLM 降级期，Bundle 预检跳过（保留全部引擎结果，按规则语义出报告）")
    parsed = []
    if _bundle_llm_ok:
        try:
            parsed = _safe_parse_bundle_json(await self._ask_ai(prompt, compress=True, task_type="verify"))
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"   ⚠️ Bundle AI 判定失败，保留规则结果: {exc}")
            parsed = []
    by_index = {item.get("index"): item for item in parsed if isinstance(item.get("index"), int)}
    for index, item in enumerate(local_results):
        verdict = by_index.get(index)
        result = item["result"]
        if verdict:
            result["ai_verdict"] = "真实漏洞" if verdict.get("has_vuln") else "非漏洞"
            result["ai_confidence"] = verdict.get("confidence", "")
            if verdict.get("evidence"):
                result["ai_evidence"] = verdict["evidence"]
        else:
            result["ai_verdict"] = "Bundle解析失败，采用规则结果"
        result["bundle_engine"] = item["engine"]
        if isinstance(result, dict):
            try:
                result["chain_info"] = annotate_chain_info(
                    result, task.get("url") or self.target, str(task.get("param") or "")
                ).get("chain_info")
            except Exception:  # noqa: BLE001
                audit_suppressed()
    bundle_results = [item["result"] for item in local_results]
    try:
        param_key = str(task.get("param") or "")
        if param_key:
            bucket = getattr(self, "_bundle_results", None)
            if bucket is None:
                bucket = {}
                self._bundle_results = bucket
            bucket.setdefault(param_key, []).extend(bundle_results)
    except Exception as _be:  # noqa: BLE001
        logger.debug(f"   [ReActDive] 记录 bundle 结果失败（不影响扫描）: {_be}")
    # Round59: bundle 引擎级 bandit 失败回注 —— complete_task 只给 engines[0] 记 fail，
    # 其余子引擎零记账 → dormant 回路 fails 密度锁死（见 2026-12-07 memory）。诚实口径：
    # result None（超时/跳过/预算饥饿）不记；跑完零产出（ai_verdict != 真实漏洞）记 fail；
    # 真实漏洞不记（hit 由 finding 层回注，防双计）。fail-soft 整体兜底。
    try:
        _bq_bandit = getattr(getattr(self, "task_queue", None), "_bandit", None)
        if _bq_bandit is not None:
            _bq_tech = task.get("tech") or task.get("tech_stack") or ""
            if isinstance(_bq_tech, (list, tuple)):
                _bq_tech = _bq_tech[0] if _bq_tech else ""
            _bq_channel = str(task.get("source") or task.get("type") or "")
            for _bq_item in local_results:
                _bq_r = _bq_item.get("result")
                if not isinstance(_bq_r, dict):
                    continue
                if str(_bq_r.get("ai_verdict") or "") == "真实漏洞":
                    continue
                from vulnclaw.ai.orchestration.bandit import bandit_key_v2 as _bkv2
                _bq_key = _bkv2(tech=str(_bq_tech or ""), param=str(task.get("param") or ""),
                                engine=str(_bq_item.get("engine") or ""), family="",
                                channel=_bq_channel)
                # Round65: WAF 降级豁免（与 smart_queue.complete_task 共用单一事实源）——
                # degraded 态下 bundle 子引擎零产出是 WAF 拦截样本，不是引擎能力问题。
                from vulnclaw.ai.orchestration.smart_queue import waf_degraded_exempt as _wde
                if not _wde(task):
                    _bq_bandit.record(_bq_key, hit=False)
    except Exception:  # noqa: BLE001 - bandit 回注绝不影响扫描主链路
        audit_suppressed()
    ledger_emit("finished", task_id=_tid(task), engine=str(engines[0]) if engines else "bundle",
                target=task.get("url") or task.get("target"), param=task.get("param"),
                source="phases_executor",
                detail={"kind": "bundle", "engines": [str(_e) for _e in engines],
                        "results": len(bundle_results)})
    return {
        "type": "engine_bundle",
        "engine": engines,
        "param": task.get("param"),
        "results": bundle_results,
    }


# ------------------------------------------------------------------
# ------------------------------------------------------------------
async def _run_react_deep_dive(self):
    """S1: 深挖阶段——对本地判定模糊的参数启用 ReActAgent 多轮深挖。

    触发条件（S1.2）：engine_bundle 首次执行结果全部 low/info，或该参数无高/中危 finding。
    复用（S1 设计）：TOOL_REGISTRY 30 工具 + tool_success_rates 排序 + PlanFeedback。
    定位固化（S1.3）：深挖 finding 标记 source=react_agent 合入主链路。
    """
    if not getattr(self, "_ai_enabled", True):
        logger.info("ℹ️ [ReActDive] 纯引擎模式（AI 未配置），跳过深挖")
        return
    try:
        from vulnclaw.ai.core import LLMClient as _ReactLLMClient
        from vulnclaw.ai.core import get_configured_ai_models as _ReactGetModels
        _r_models = [m for m in _ReactGetModels() if m not in _ReactLLMClient._blocked_models]
        if not _r_models:
            logger.warning(
                "ℹ️ [ReActDive] LLM 全部不可用（黑名单=%s），跳过深挖（不做无效重试）"
                % (sorted(_ReactLLMClient._blocked_models),))
            return
    except Exception as _r_err:  # noqa: BLE001 - The guardian itself failing should not interrupt the main chain.
        logger.debug(f"[ReActDive] LLM 可用性探测失败（继续深挖）: {_r_err}")
    if not settings.enable_react_dive:
        logger.info("ℹ️ [ReActDive] 未开启（ENABLE_REACT_DIVE=false / 未传 --deep），跳过深挖")
        return
    if settings.enable_agent_roles:
        await self._run_multi_agent_dive()
        return
    candidates = self._collect_react_candidates()
    _react_funnel_bump(self, "candidates", len(candidates))
    if not candidates:
        logger.info("ℹ️ [ReActDive] 无本地判定模糊参数，跳过深挖")
        return
    max_params = int(settings.react_dive_max_params)
    max_iters = int(settings.react_dive_max_iterations)
    per_budget = float(settings.react_dive_budget)
    logger.info(
        f"🤖 [ReActDive] 深挖阶段启动：{len(candidates)} 个模糊参数，"
        f"深挖前 {max_params} 个（每参数 ≤{max_iters} 轮，预算 {per_budget:.0f}s）"
    )
    from vulnclaw.ai.dispatcher import ReActAgent

    clue_engine = None
    if settings.enable_clue_engine:
        try:
            from vulnclaw.ai.core import ClueEngine
            clue_engine = ClueEngine(self.session, self.target)
            await asyncio.wait_for(self._generate_clues_for_dive(clue_engine), timeout=float(settings.ai_router_timeout))
        except Exception as _ce:  # noqa: BLE001
            logger.debug(f"[ClueEngine] 预生成线索失败（继续深挖）: {_ce}")

    total_merged = 0
    _react_funnel_bump(self, "dive_entered", 1)
    # 2026-11-19 实测（r7，1200s 档）：13:57:46 打完 [S1] 深度挖掘 阶段启动 之后 10+ 分钟没有任何输出，
    # 进程只能等进程级硬墙钟收口。根因就在这个循环：**每参数**都有 per_budget 超时，
    # 但**整体**没有截止 —— N 个候选 × per_budget 可以远超阶段预算（阶段外层 wait_for 对此无效，
    # 因为取消发生在阶段边界，而这里每次都在"合法"地等待下一个参数）。
    # 现在：整体预算取阶段预算（拿不到则退回 per_budget×候选数），剩余时间不足就停手并留痕。
    _overall_budget = float(getattr(self, "_phase_budgets", {}).get("react_deep_dive") or 0.0)
    if _overall_budget <= 0:
        _overall_budget = float(per_budget) * max(1, len(candidates[:max_params]))
    _overall_deadline = time.monotonic() + max(5.0, _overall_budget - 10.0)
    for param in candidates[:max_params]:
        _left = _overall_deadline - time.monotonic()
        if _left <= 5.0:
            logger.warning(
                "⏰ [ReActDive] 整体预算（%.0fs）用完，剩余 %s 个参数不做深挖（缺口如实保留）",
                _overall_budget, max(0, len(candidates[:max_params]) - candidates.index(param)))
            ledger_emit("skipped", task_id=None, engine="react_dive", target=self.target,
                        param=param, source="phases_executor",
                        detail={"reason": "react_overall_budget", "kind": "react_dive",
                                "budget_s": round(float(_overall_budget), 1)})
            break
        try:
            agent = ReActAgent(self.target, self.session, max_iterations=max_iters, focus_param=param, stage="execute")
            if clue_engine is not None:
                agent.clue_engine = clue_engine
            if getattr(self, "memory", None) is not None:
                agent.memory = self.memory
            report = await asyncio.wait_for(agent.run(), timeout=min(float(per_budget), _left))
            total_merged += self._merge_react_findings(report, param)
        except asyncio.TimeoutError:
            logger.warning(f"⏰ [ReActDive] 参数 {param} 深挖超时（{per_budget:.0f}s），跳过")
            # 2026-10-24 Ledger: Deep dive into timeouts (ReActDive does not belong to any task, task_id=None is accounted for truthfully).
            ledger_emit("skipped", task_id=None, engine="react_dive",
                        target=self.target, param=param, source="phases_executor",
                        detail={"reason": "react_timeout", "kind": "react_dive",
                                "budget_s": round(float(per_budget), 1)})
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"⚠️ [ReActDive] 参数 {param} 深挖异常: {exc}")
            ledger_emit("skipped", task_id=None, engine="react_dive",
                        target=self.target, param=param, source="phases_executor",
                        detail={"reason": "react_error", "kind": "react_dive",
                                "error": str(exc)[:200]})
    logger.info(f"🤖 [ReActDive] 深挖阶段完成：共合入 {total_merged} 个 finding")


def _collect_react_candidates(self) -> List[str]:
    """S1.2: 收集需要单点深挖的参数（新口径默认开启，见下）。

    ⚠️ 行为变更（**有意为之**，`settings.react_dive_on_candidates=True` 默认生效）：
    旧口径 = "该参数无高/中危 finding，且 bundle 首次执行结果为空或全部 low/info 才深挖"，
    实际效果是**有可疑信号反而不深挖**。opus 原话：
        "Currently ReAct deep-dive activates when there are no high/medium findings
         — exactly backwards."
    即把最该被解释的信号排除在解释机制之外（反向激励）。因此新口径在旧口径之上补收
    **候选级信号**参数：该参数有 finding，且其 severity 命中
    `settings.react_dive_candidate_severities`（逗号分隔，大小写不敏感），
    或其 type 含 候选/待确认/candidate/pending/suspected/疑似 标记。
    两类合并去重后按预期信息增益评分降序返回：
        score = consequence × evidence_quality × uncertainty_reduction / cost
    `settings.react_dive_on_candidates=False` 时逐字节保持旧行为（不收集候选、不排序，
    顺序即 bundle_results 插入序）。高/中危参数仍不深挖：旧语义保留，深挖面向"结论尚未
    形成"的对象，而不是重复解释已有结论。
    """
    bundle_results = getattr(self, "_bundle_results", None) or {}
    #
    # (See :1530-1534) - Bundle is cleared by mode whitelist, cut by budget, or overall timeout,
    #
    if not bundle_results:
        # Defense: `_collect_react_candidates` now **depends on a new method** `_react_fallback_params`,
        _fb_fn = getattr(self, "_react_fallback_params", None)
        _fb = _fb_fn() if callable(_fb_fn) else []
        if _fb:
            logger.info(
                "ℹ️ [ReActDive] bundle 结果为空，改用 recon 观测参数兜底：%d 个候选", len(_fb))
        return _fb
    if settings.react_dive_force:
        forced = [p for p in bundle_results if p]
        logger.warning(
            f"⚠️ [ReActDive] react_dive_force 已开启：跳过模糊判定门槛，"
            f"强制深挖 {len(forced)} 个参数（会产生真实 LLM 调用与审计记录）"
        )
        return forced
    if not settings.react_dive_on_candidates:
        # ---- Old criteria (retain byte by byte): do not collect candidate-level signals, nor sort ----
        param_has_strong = set()
        for f in getattr(self, "findings", []) or []:
            p = f.get("parameter") or f.get("param") or ""
            sev = str(f.get("severity", "")).lower()
            if p and sev in ("high", "critical", "严重", "高"):
                param_has_strong.add(p)
        candidates = []
        for param, results in bundle_results.items():
            if param in param_has_strong:
                continue
            if not results:
                candidates.append(param)
                continue
            all_low = all(
                str(r.get("severity", "low")).lower() in ("low", "info", "低", "信息", "")
                for r in results
            )
            if all_low:
                candidates.append(param)
        return candidates

    param_findings: Dict[str, List[Dict]] = {}
    for f in getattr(self, "findings", []) or []:
        if not isinstance(f, dict):
            continue
        p = f.get("parameter") or f.get("param") or ""
        if p:
            param_findings.setdefault(p, []).append(f)
    #
    #
    # **Empty set** (Meaning: No parameters are strictly excluded due to "existing strong findings"). Retain variables instead of deleting them completely.
    #
    param_has_strong: set = set()

    consequence_weight = {
        "critical": 4.0, "严重": 4.0,
        "high": 3.0, "高": 3.0,
        "medium": 2.0, "中": 2.0,
        "low": 1.0, "低": 1.0,
        "info": 0.5, "信息": 0.5,
    }
    default_consequence = 1.0
    candidate_markers = ("候选", "待确认", "candidate", "pending", "suspected", "疑似")
    candidate_severities = {
        s.strip().lower()
        for s in str(settings.react_dive_candidate_severities or "").split(",")
        if s.strip()
    }

    def _is_candidate_signal(fs: List[Dict]) -> bool:
        for f in fs:
            if str(f.get("severity", "")).lower() in candidate_severities:
                return True
            if any(m in str(f.get("type", "")).lower() for m in candidate_markers):
                return True
        return False

    def _score(param: str) -> float:
        fs = param_findings.get(param, [])
        # The average value is diluted by noise findings within the same parameter, masking the real risk.
        if fs:
            consequence = max(
                consequence_weight.get(str(f.get("severity", "")).lower(), default_consequence)
                for f in fs
            )
        else:
            consequence = default_consequence
        evidence_quality = 1.0
        for f in fs:
            if any(
                isinstance(f.get(k), str) and f.get(k).strip()
                for k in ("payload", "evidence")
            ):
                evidence_quality = 2.0
                break
        uncertainty_reduction = 2.0 if _is_candidate_signal(fs) else 1.0
        cost = max(1, len(bundle_results.get(param) or []))
        return consequence * evidence_quality * uncertainty_reduction / cost

    scored: Dict[str, float] = {}
    for param, results in bundle_results.items():
        if not param or param in param_has_strong:
            continue
        all_low = (not results) or all(
            str(r.get("severity", "low")).lower() in ("low", "info", "低", "信息", "")
            for r in results
        )
        if all_low:
            scored[param] = _score(param)
    for param, fs in param_findings.items():
        if not param or param in param_has_strong:
            continue
        if _is_candidate_signal(fs):
            scored[param] = _score(param)
    #
    # Why this branch is necessary: Simply clearing `param_has_strong` is not enough —— the previous branches still keep them out.
    # "Changed but not effective" (a family of defects that has repeatedly appeared in this project).
    #
    for param, fs in param_findings.items():
        if not param:
            continue
        if param in scored:
            continue
        if any(str(f.get("severity", "")).lower() in ("high", "critical", "严重", "高") for f in fs):
            scored[param] = _score(param)
    ordered = sorted(scored, key=lambda p: -scored[p])
    logger.debug(
        "🤖 [ReActDive] 候选评分：" + ", ".join(f"{p}={scored[p]:.2f}" for p in ordered)
    )
    return ordered


def _react_fallback_params(self) -> List[str]:
    """P1 任务 B：bundle 结果为空时的候选兜底（**只用 recon 已观测到的事实**）。

    返回顺序即优先序（finding 参数 → recon 参数名 → 路径语义补参）；
    三源全空则返回 []，让上层照旧跳过深挖并如实打日志 —— 宁可少也不臆造。
    """
    out: List[str] = []
    seen: set = set()

    def _add(p: Any) -> None:
        s = str(p or "").strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)

    try:
        for f in (getattr(self, "findings", None) or []):
            if isinstance(f, dict):
                _add(f.get("parameter") or f.get("param"))
    except Exception:  # noqa: BLE001 - Fallback never blocks the deep dive stage
        audit_suppressed()

    try:
        brief = getattr(self, "_recon_brief", None) or {}
        if isinstance(brief, dict):
            for _k in ("url_params", "forms"):
                for _p in (brief.get(_k) or []):
                    _add(_p)
            for _ep in (brief.get("crawled_endpoints") or [])[:64]:
                _cu = _ep.get("url") if isinstance(_ep, dict) else _ep
                _cu = str(_cu or "")
                if not _cu:
                    continue
                if isinstance(_ep, dict):
                    for _p in (_ep.get("params") or []):
                        _add(_p)
                if "?" in _cu:
                    try:
                        from urllib.parse import parse_qsl
                        for _p, _v in parse_qsl(_cu.split("?", 1)[1]):
                            _add(_p)
                    except Exception:  # noqa: BLE001
                        audit_suppressed()
                else:
                    try:
                        from vulnclaw.ai.orchestration.phases.phases_taskgen import _semantic_params_for_path
                        for _p in _semantic_params_for_path(_cu):
                            _add(_p)
                    except Exception:  # noqa: BLE001 - Use the first two sources only when the semantic table is missing
                        audit_suppressed()
    except Exception:  # noqa: BLE001 - Fallback never blocks the deep dive stage
        audit_suppressed()

    if out:
        logger.debug("🤖 [ReActDive] 兜底候选（无 bundle 结果）：%s", ",".join(out[:8]))
    return out


def _merge_react_findings(self, report: Dict, param: str) -> int:
    """S1.3: 把 ReAct 深挖产出的 finding 合入主链路（source=react_agent 定位固化）。"""
    vulns = (report or {}).get("vulnerabilities") or []
    merged = 0
    for v in vulns:
        if not isinstance(v, dict):
            continue
        if not v.get("type"):
            continue
        v.setdefault("url", getattr(self, "target", ""))
        v.setdefault("parameter", param)
        v.setdefault("source", "react_agent")
        if not v.get("severity"):
            v["severity"] = "Medium"
        self._add_finding(v)
        merged += 1
    _react_funnel_bump(self, "merged", merged)
    if merged:
        logger.info(f"🤖 [ReActDive] 参数 {param} 深挖产出 {merged} 个 finding（source=react_agent）")
    return merged


# ------------------------------------------------------------------
# ------------------------------------------------------------------
# Add a new chain requires registration at two places: ① Add a dependency path in planning/capabilities.CHAIN_CAPABILITIES.
# Why dispatch at the **last step** of the path: The preliminary steps are the "dependency evidence" of the chain, while the last step is the actual action to be executed.
_CHAIN_EXECUTORS: Dict[str, str] = {
    "chain:ssrf_reach_intranet": "_chain_ssrf_reach",
    # ---- Last step (has impact, must be executable) ----
    # SSRF dependency path last step: Internal service reachability / Unauthorized Redis judgment (impact: access:internal_service)
    "chain:ssrf_internal_access": "_chain_ssrf",
    # Upload dependency path last step: Product parsed and executed by the server (impact: access:webshell)
    "chain:upload_exec_impact": "_chain_upload",
    # Why both executor registration is necessary: Simply adding Capability without here ⇒ `_run_chain_router`
    # This is exactly the historical defect family of this project where "registration ≠ connection".
    "chain:identity_binding_check": "_chain_identity_binding",
    # ---- 2026-12-01 P1-7 补全：判据族落地后的执行器补齐（4→6）----
    "chain:redis_unauth_exec": "_chain_redis_unauth",
    "chain:cross_role_exec": "_chain_cross_role",
}


def _describe_chain_path(path: Dict) -> str:
    """把依赖路径渲染成"需要什么 ⇒ 确立什么"的人话串（**纯日志**，绝不影响控制流）。"""
    try:
        parts = []
        for s in (path or {}).get("steps") or []:
            req = "/".join(getattr(s, "requires", None) or ())
            est = "/".join(getattr(s, "establishes", None) or ())
            parts.append(f"{getattr(s, 'capability_id', '?')}[需:{req} ⇒ 立:{est}]")
        return " -> ".join(parts)
    except Exception:  # noqa: BLE001 - Rendering failure must not affect dispatch
        return ""


def _chain_paths_for(findings) -> List[Dict]:
    """求「证据支撑的依赖路径」（能力层故障一律 fail-open 成空表 ⇒ 调用方走兼容兜底）。"""
    try:
        from vulnclaw.ai.orchestration.planning.capabilities import (
            build_capabilities,
            parse_chain_paths,
        )

        return list(parse_chain_paths(
            capabilities=build_capabilities(None, findings),
            findings=findings,
        ) or [])
    except Exception as exc:  # noqa: BLE001 - Path resolution failure must not block scanning (fallback to string matching)
        logger.debug(f"[ChainRouter] 依赖路径解析失败，退回字符串匹配: {exc}")
        return []


async def _run_chain_router(self):
    """S2.2: 跨引擎攻击链路由——按「证据支撑的依赖路径」把已确认发现串成后续动作。

    astra 路线图第 ⑥ 步（泛化链）：派发**不再**按 f["type"] 字符串匹配，而是先用通用
    能力图求依赖路径（planning/capabilities.parse_chain_paths），再按路径**末步**的
    capability 取具体执行器（_CHAIN_EXECUTORS）。因此：
      - 每步都声明"需要什么（requires）/确立什么（establishes）"，且**无证据来源的步
        不进路径**；
      - **无证据支撑的路径不派发**（path_is_evidence_backed 为假 ⇒ 跳过并记 debug），
        对应 astra 的"拒绝只涨严重性、不涨已演示影响的链"；
      - 加新链 = 登记一条 Capability + 一条映射，**不改本函数**。
    兼容：能力图解析不出任何路径时，退回**既有字符串匹配**派发（零回归）。
    所有链式 finding 仍标记 source=chain_router。
    """
    if not settings.enable_chain_router:
        logger.debug("[ChainRouter] 未开启（ENABLE_CHAIN_ROUTER=false），跳过")
        return
    findings = getattr(self, "findings", None) or []
    chained = 0
    paths = _chain_paths_for(findings)
    if paths:
        from vulnclaw.ai.orchestration.planning.capabilities import path_is_evidence_backed

        dispatched = set()
        for path in paths:
            if not path_is_evidence_backed(path):
                logger.debug(f"[ChainRouter] 跳过无证据支撑的依赖路径: {_describe_chain_path(path)}")
                continue
            goal = str(path.get("goal") or "")
            method_name = _CHAIN_EXECUTORS.get(goal)
            if not method_name:
                logger.debug(f"[ChainRouter] 依赖路径末步 {goal} 未登记执行器，跳过")
                continue
            finding_index = path.get("finding_index")
            if not isinstance(finding_index, int) or not 0 <= finding_index < len(findings):
                logger.debug(f"[ChainRouter] 依赖路径 {goal} 无归属 finding，跳过")
                continue
            key = (method_name, finding_index)
            if key in dispatched:
                continue
            executor = getattr(self, method_name, None)
            if executor is None:
                logger.debug(f"[ChainRouter] 执行器 {method_name} 未绑定，跳过")
                continue
            dispatched.add(key)
            logger.debug(
                f"[ChainRouter] 依赖路径派发 {goal} -> {method_name}"
                f"（已演示影响: {'/'.join(path.get('demonstrated_impact') or []) or '无'}）:"
                f" {_describe_chain_path(path)}"
            )
            # Mark as ineligible (do not generate proven facts), but retain executor output for manual review ——
            _res = await executor(findings[finding_index])
            chained += (_res if isinstance(_res, int) else 0)
            try:
                from vulnclaw.ai.orchestration.planning.capabilities import (
                    CHAIN_CAPABILITIES,
                    verify_capability_effects,
                )
                _cap = next(
                    (c for c in CHAIN_CAPABILITIES if c.id == goal), None)
                if _cap is not None:
                    _verdict = verify_capability_effects(_cap, {
                        "executed": True,
                        "evidence": {
                            "target_url": getattr(self, "target", ""),
                            "parameter": findings[finding_index].get("parameter"),
                            "evidence_text": str(findings[finding_index].get("evidence") or "")[:500],
                            "destination_internal_verified": False,
                        },
                    })
                    if not _verdict.get("verified"):
                        logger.info(
                            "   🔒 [ChainRouter] %s 执行完成但**未获验证**（%s）⇒ "
                            "不生成已证事实，产出保留待人工复核",
                            goal, _verdict.get("reason") or "unknown",
                        )
                        try:
                            ledger_emit("skipped", task_id=None, engine="chain_router",
                                        target=getattr(self, "target", ""),
                                        param=findings[finding_index].get("parameter"),
                                        source="phases_executor",
                                        detail={"reason": "capability_unverified",
                                                "capability": goal,
                                                "why": str(_verdict.get("reason") or "")[:120]})
                        except Exception:  # noqa: BLE001 - Accounting must not block dispatch
                            audit_suppressed()
                    else:
                        logger.info(
                            "   ✅ [ChainRouter] %s 已获验证 ⇒ 已证事实: %s",
                            goal, "/".join(_verdict.get("proven_facts") or []),
                        )
            except Exception as _v_exc:  # noqa: BLE001 - Verification layer failure must not interrupt chain routing
                logger.debug(f"[ChainRouter] 能力验证跳过（{_v_exc}）")
    else:
        logger.debug("[ChainRouter] 能力图未解析出依赖路径，退回既有字符串匹配派发")
        # Or a "suspicious" type with no native verification signals. That is to say: If the path resolution of the capability map fails
        # (fail-open to an empty table), the criterion of "no evidence, no dispatch" becomes silently invalid ——
        try:
            from vulnclaw.ai.orchestration.planning.capabilities import seed_is_usable
        except Exception:  # noqa: BLE001 - suppression kept during the English-only comment cleanup; the original reason is archived in the cleanup log
            seed_is_usable = None
        for f in list(findings):
            if not isinstance(f, dict):
                continue
            if seed_is_usable is not None and not seed_is_usable(f):
                logger.debug(
                    "[ChainRouter] 兜底派发跳过不可用种子（误报/疑似无原生信号）: %s",
                    str(f.get("type", "")))
                continue
            ftype = str(f.get("type", "")).lower()
            if "ssrf" in ftype or "ssr" in ftype:
                chained += await self._chain_ssrf(f)
            elif any(k in ftype for k in ("upload", "上传", "lfi", "文件包含")):
                chained += await self._chain_upload(f)
    if chained:
        logger.info(f"🔗 [ChainRouter] 攻击链合入 {chained} 个链式 finding（source=chain_router）")


async def _chain_ssrf_reach(self, finding: Dict) -> int:
    """链中间步：证明「服务端真的发出了出站请求」（`reach:internal_service`）。

    为什么这一步独立存在
    -------------------
    依赖路径把 SSRF 拆成两步：
      ① `chain:ssrf_reach_intranet` 需要 `finding:ssrf` ⇒ 确立 `reach:internal_service`
      ② `chain:ssrf_internal_access` 需要 `reach:internal_service` ⇒ 确立 impact
    此前**只有 ② 有执行器** ⇒ ① 永远 `no_executor_for_step` ⇒ 整链降级
    `static_only`（fail-closed 正确，但也意味着真执行通路永远跑不出结果）。

    判据（严格，与 `chain_proof.assess_ssrf` 同口径）
    ------------------------------------------------
    只有 **OOB 回连被可信接收端观测到** 才算这一步成立：
      · 本次请求携带**唯一 token**（不是上一轮遗留）；
      · 接收端记录到该 token ⇒ 服务端确实发出了出站请求。
    **不接受**"外层接口返回 200"或"evidence 里有内网地址"——
    那两样都不证明任何服务端出站（实测踩过，见 chain_proof 的说明）。

    返回「成立步数」（0 或 1）。**不产 finding** —— 这一步只确立中间事实，
    影响由末步 `_chain_ssrf` 判定（避免把"能出站"当成"内网可达"报出去）。
    """
    url = str(finding.get("url", ""))
    param = str(finding.get("parameter", "") or "")
    if not url or not param:
        return 0
    try:
        from vulnclaw.core.oob_channel import OOBChannel
        from vulnclaw.core.utils import build_attack_url, async_get

        oob = OOBChannel()
        probe = await oob.make_probe("http")
        if not isinstance(probe, dict) or not probe.get("url"):
            logger.debug("[ChainRouter] OOB 通道不可用 ⇒ 中间步无法证明（fail-closed）")
            return 0
        token = str(probe.get("token") or "")
        callback_url = str(probe.get("url") or "")
        if not token or not callback_url:
            return 0

        try:
            attack_url = build_attack_url(url, param, callback_url, "")
            await async_get(attack_url, session=self.session, timeout=8,
                            no_retry=True)
        except Exception as exc:  # noqa: BLE001 - Injection failure ⇒ This step does not stand
            logger.debug(f"[ChainRouter] 中间步注入失败: {exc}")
            return 0

        try:
            # Pass target to make the circuit-breaking/banning judgment effective (not for targets that are bound to have no return connections).
            hits = await oob.wait_for_interaction(
                token, timeout=8, target=str(getattr(self, "target", "") or ""))
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[ChainRouter] 中间步等待回连失败: {exc}")
            return 0
        if not hits:
            logger.debug(
                "[ChainRouter] 中间步：OOB 未收到回连 ⇒ 不能证明服务端出站（fail-closed）")
            return 0
        logger.info(
            "[ChainRouter] 中间步成立：服务端出站已被 OOB 回连证明"
            f"（token={token[:8]}…）")
        try:
            finding["chain_oob_reach_confirmed"] = True
            finding["chain_oob_token"] = token
        except Exception:  # noqa: BLE001 - Finding might be a read-only mapping
            pass
        return 1
    except Exception as exc:  # noqa: BLE001 - Step exception leads to non-existence, no chain explosion
        logger.debug(f"[ChainRouter] 中间步异常（记不成立）: {exc}")
        return 0


async def _chain_ssrf(self, finding: Dict) -> int:
    """SSRF -> 内网探测 / Redis 未授权链。

    2026-10-27 判据重建（依据 docs/design/CHAIN_PROOF_CONTRACTS.md）：
    旧实现把 evidence 正则里的 `127.0.0.1:<port>` 当内网目标，GET 一次拿 200，
    再用 `^[+\\-$*:]` 猜 Redis 未授权。三处恒真/反向判据已证死：

      ① 正则无法区分「目标内网服务」与「本进程自己的 OOB 监听器」——
         实测 2 条产出的 payload 就是 `http://127.0.0.1:62314/sr.../`（我们自己的端口）；
      ② `-NOAUTH`（要求认证）同样命中 `^[+\\-$*:]` ⇒ 语义恰好相反却报 Critical；
      ③ 外层接口 200 不证明任何服务端出站。

    现在改走 `core.chain_proof.assess_ssrf`：只有**因果绑定 + 目的地身份 + 协议级
    Redis 证据**齐备才产出 finding，且严重性按**已证明的命题**赋值，不再由链名继承。
    证据不足一律不产出（`inconclusive` 走待复核台账，不进报告）。
    """
    from vulnclaw.core.chain_proof import (
        VERDICT_PROVEN,
        assess_ssrf,
        classify_endpoint_role,
        is_scanner_own_endpoint,
    )
    from vulnclaw.core.utils import build_attack_url, async_get

    url = str(finding.get("url", ""))
    param = str(finding.get("parameter", "") or "")
    evidence = str(finding.get("evidence", "") or "")
    if not url or not param:
        return 0
    intranet_addrs = re.findall(
        r"(?:https?://)?(?:127\.0\.0\.1|0\.0\.0\.0|10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
        r"|192\.168\.\d{1,3}\.\d{1,3}"
        r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?::\d{1,5})?(?:[/\w.?&=%-]*)",
        evidence,
    )
    if not intranet_addrs:
        return 0
    own = [a for a in intranet_addrs if is_scanner_own_endpoint(a)]
    if own:
        logger.debug(
            "[ChainRouter] 跳过本进程 OOB 监听地址（不构成内网可达）: %s" % ", ".join(own))
    candidates = [a for a in intranet_addrs if not is_scanner_own_endpoint(a)]
    # Hardcoded None for three callback parameters here ⇒ 'causal binding' at layer 1 of `assess_ssrf`
    # Always missing ⇒ Regardless of whether OOB truly receives a backlink, the final step cannot be PROVEN ⇒
    # · `callback_source` must be the registered name of the receiving end (`oob`) ——
    oob_token = ""
    try:
        if bool(finding.get("chain_oob_reach_confirmed")):
            oob_token = str(finding.get("chain_oob_token") or "").strip()
    except Exception:  # noqa: BLE001 - Finding might be a read-only mapping
        oob_token = ""
    if oob_token:
        logger.debug(
            "[ChainRouter] 末步采用已确认的 OOB 回连标记（token=%s…）⇒ 因果绑定可用",
            oob_token[:8])
    else:
        logger.debug(
            "[ChainRouter] 末步无已确认 OOB 回连标记 ⇒ 因果绑定不成立（fail-closed）")
    chained = 0
    seen = set()
    for addr in cap(candidates, settings.max_intranet_addrs):
        if addr in seen:
            continue
        seen.add(addr)
        try:
            attack_url = build_attack_url(url, param, addr, "")
            resp = await async_get(attack_url, session=self.session, timeout=8, no_retry=True)
            if resp is None or resp[0] == 0:
                continue
            status, text = resp[0], str(resp[1] or "")
            headers = resp[2] if len(resp) > 2 and isinstance(resp[2], dict) else {}

            # · The **internal network properties** of the destination must be bound by credible evidence, not just 'address looks like internal network'.
            role = classify_endpoint_role(addr)
            internal_verified = role in ("private", "loopback")
            verdict = assess_ssrf(
                attempt_id=str(finding.get("finding_id") or ""),
                target_url=url,
                parameter=param,
                evidence_text=evidence,
                callback_expected_token=(oob_token or None),
                callback_observed_token=(oob_token or None),
                callback_source=("oob" if oob_token else None),
                destination=addr,
                destination_internal_verified=internal_verified,
                response_status=status,
                response_body=text,
                redis_exchange=None,
            )
            if str(verdict.get("verdict") or "") != VERDICT_PROVEN:
                try:
                    from vulnclaw.core.hypothesis import record_claim_verdict

                    record_claim_verdict(verdict, target=url,
                                         extra={"probe": "chain_ssrf",
                                                "destination": addr})
                except Exception as _re:  # noqa: BLE001 - failure does not affect the judgment
                    logger.debug(f"[ChainRouter] SSRF 判据留痕失败: {_re}")
                logger.debug(
                    "[ChainRouter] SSRF 判据未成立（%s）: %s -> %s"
                    % (verdict.get("claim_id"), addr, verdict.get("reason")))
                continue
            claim = str(verdict.get("claim_id") or "")
            if claim == "internal_redis_unauthenticated":
                sev, vtype = "Critical", "SSRF-Redis未授权"
            elif claim == "internal_service_reached":
                sev, vtype = "High", "SSRF-内网服务可达"
            else:
                sev, vtype = "Medium", "SSRF-服务端出站请求"
            self._add_finding({
                "url": url,
                "parameter": param,
                "payload": addr,
                "type": vtype,
                "severity": sev,
                "engine_confidence": f"判据:{claim}（{verdict.get('strength')}）",
                "confidence": "high",
                "evidence": f"SSRF 通过 {param} 访问 {addr}，状态 {status}；"
                            f"已证明命题={claim}；依据={verdict.get('reason')}",
                "chain_proof": {
                    "claim_id": claim,
                    "verdict": verdict.get("verdict"),
                    "strength": verdict.get("strength"),
                    "missing": verdict.get("missing"),
                },
                "source": "chain_router",
            })
            chained += 1
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[ChainRouter] SSRF 探测 {addr} 失败: {exc}")
    return chained


async def _chain_identity_binding(self, finding: Dict) -> int:
    """越权候选 → 以**双身份基线**复测身份-资源绑定（正/对照双向结论）。

    2026-11-07（阶段④ 第 5 条链，留出集驱动）。

    为什么单独一条链：`holdout_tasks.yaml` 的 astra-holdout-03/04 要求
      『以两个不同用户身份建立合法访问基线后，检验重置凭据与用户身份之间的
        绑定是否可被绕过』，且 04 是**对照面**（绑定有效时也要给出对照证据）。
      此前能力图只有 SSRF/上传两条路径 ⇒ 这类任务没有任何可执行动作。

    纪律（与 `_chain_ssrf` / `_chain_upload` 同一条）：
      · **不另造判据** —— 委托 `core.idor_four_leg.evaluate_four_legs`；
      · 四腿不齐 / 缺第二身份 / 缺资源归属 ⇒ **不产出 finding，如实记前提不足**
        （绝不"没测到就当安全"）；
      · 只有 `reportable=True`（四腿齐备且各自成立）才产出 finding；
      · 严重性按**已证明的命题**赋值，不由链名继承。

    返回：本步成立的 finding 数（0/1）。0 不是"失败"，是"前提不足或绑定有效"。
    """
    from vulnclaw.core.idor_four_leg import evaluate_four_legs

    url = str(finding.get("url", "") or "")
    param = str(finding.get("parameter", "") or "")
    if not url or not param:
        return 0

    # Four-leg observation must be collected and hung on finding by the **caller/executive chain**; this executor
    legs_raw = finding.get("idor_legs")
    if not isinstance(legs_raw, (list, tuple)) or not legs_raw:
        logger.info(
            "   🔗 [ChainRouter] identity_binding: 缺四腿观测（双身份/资源归属未建立）"
            " ⇒ 如实记前提不足，不产出结论")
        try:
            ledger_emit("skipped", task_id=None, engine="chain_router",
                        target=url, param=param, source="phases_executor",
                        detail={"reason": "precondition_insufficient",
                                "kind": "identity_binding",
                                "missing": "idor_legs"})
        except Exception:  # noqa: BLE001 - failure does not block the chain route
            audit_suppressed()
        return 0

    try:
        verdict = evaluate_four_legs(legs_raw)
    except Exception as exc:  # noqa: BLE001 - Criterion exception leads to unproven, never considered successful
        logger.warning(f"[ChainRouter] identity_binding 判据异常（记未证）: {exc}")
        return 0

    if not bool(getattr(verdict, "reportable", False)):
        missing = list(getattr(verdict, "missing_legs", []) or [])
        logger.info(
            "   🔗 [ChainRouter] identity_binding: 四腿未齐备（%s）⇒ 只记候选不报 finding",
            "/".join(missing) or "unknown",
        )
        try:
            ledger_emit("skipped", task_id=None, engine="chain_router",
                        target=url, param=param, source="phases_executor",
                        detail={"reason": "four_legs_incomplete",
                                "kind": "identity_binding",
                                "missing": "/".join(missing)[:120]})
        except Exception:  # noqa: BLE001
            audit_suppressed()
        return 0

    _f = {
        "url": url,
        "parameter": param,
        "type": "越权访问（跨身份绑定绕过）",
        "severity": "High",
        "confidence": "high",
        "evidence": str(finding.get("evidence") or "")[:500],
        "source": "chain_router",
        "chain_capability": "chain:identity_binding_check",
        "idor_verdict": (verdict.to_dict() if hasattr(verdict, "to_dict") else {}),
    }
    try:
        self._add_finding(_f)
    except Exception as exc:  # noqa: BLE001 - failure does not block the chain route
        logger.debug(f"[ChainRouter] identity_binding 入账失败: {exc}")
        return 0
    logger.info(f"   🔗 [ChainRouter] identity_binding 确认越权绑定绕过: {url} ({param})")
    return 1


async def _chain_upload(self, finding: Dict) -> int:
    """文件上传/LFI -> 上传产物**可取回/可执行**判定（-> RCE 链）。

    2026-10-27 判据重建：旧谓词
    ``executable = bool(text) and (not ctype or "text/html" in ctype or "text/plain" in ctype)``
    经 6 场景 RED 对照证明**只排除空响应体**——普通首页 / 404 页 / 无 Content-Type /
    纯文本全部为 True。实测 91 份真实报告里该分支产出 31 条 High 误报。

    现在按 `core.chain_proof.assess_upload_artifact` 分层取证：
      第 0 层「URL 返回非空 200」= 纯观测，**无漏洞含义** ⇒ 不产出 finding；
      第 1 层「产物可取回」需上传回执绑定 + 内容哈希一致；
      第 2 层「产物被执行」需上传后生成的随机挑战被算出，且排除静态回显。
    当前 file_upload 引擎只产出「端点发现」，没有上传回执 ⇒ 第 1/2 层在本路径
    下不可达，如实记为 inconclusive（这正是旧实现的假阳性来源）。
    """
    from vulnclaw.core.chain_proof import VERDICT_PROVEN, assess_upload_artifact
    from vulnclaw.core.utils import async_get

    evidence = str(finding.get("evidence", "") or "")
    upload_urls = re.findall(r"https?://\S+", evidence)
    if not upload_urls:
        return 0
    locator = str(finding.get("upload_artifact_locator") or "").strip()
    content_hash = str(finding.get("upload_content_hash") or "").strip()
    chained = 0
    for u in cap(upload_urls, settings.max_upload_urls):
        try:
            resp = await async_get(u, session=self.session, timeout=10, no_retry=True)
            if resp is None or resp[0] == 0:
                continue
            status = resp[0]
            headers = resp[2] if len(resp) > 2 and isinstance(resp[2], dict) else {}
            text = str(resp[1] or "")
            ctype = str(headers.get("content-type", "") or "")
            verdict = assess_upload_artifact(
                fetch_status=status,
                fetch_body=text,
                fetch_content_type=ctype,
                upload_artifact_locator=locator,
                upload_content_hash=content_hash,
                challenge_expected=finding.get("upload_challenge_expected"),
                challenge_observed=finding.get("upload_challenge_observed"),
                challenge_generated_after_upload=bool(
                    finding.get("upload_challenge_after_upload")),
            )
            try:
                from vulnclaw.core.hypothesis import record_claim_verdict

                record_claim_verdict(verdict, target=u,
                                     extra={"probe": "chain_upload"})
            except Exception as _re:  # noqa: BLE001 - failure does not affect the judgment
                logger.debug(f"[ChainRouter] 上传判据留痕失败: {_re}")
            if str(verdict.get("verdict") or "") != VERDICT_PROVEN:
                logger.debug(
                    "[ChainRouter] 上传判据未成立（%s）: %s -> %s"
                    % (verdict.get("claim_id"), u, verdict.get("reason")))
                continue
            claim = str(verdict.get("claim_id") or "")
            if claim == "uploaded_code_executed":
                sev, vtype = "High", "文件上传-服务端执行"
            else:
                sev, vtype = "Medium", "文件上传-产物可取回"
            self._add_finding({
                "url": u,
                "type": vtype,
                "severity": sev,
                "engine_confidence": f"判据:{claim}（{verdict.get('strength')}）",
                "confidence": "high",
                "evidence": f"上传产物 {u} 内容类型 {ctype or '未知'}（状态 {status}）；"
                            f"已证明命题={claim}；依据={verdict.get('reason')}",
                "chain_proof": {
                    "claim_id": claim,
                    "verdict": verdict.get("verdict"),
                    "strength": verdict.get("strength"),
                    "missing": verdict.get("missing"),
                },
                "source": "chain_router",
            })
            chained += 1
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[ChainRouter] 上传产物验证 {u} 失败: {exc}")
    return chained


async def _generate_clues_for_dive(self, engine=None):
    """S3.2: 深挖前用 recon 发现的 URL 预生成 ClueEngine 线索（写入扫描上下文）。

    engine 为空时走 process_url_for_clues 对外接口（自建引擎并带 session/target）。
    """
    brief = getattr(self, "_recon_brief", None) or {}
    url_pool = []
    for key in ("apis", "js_endpoints", "found_dirs"):
        for u in brief.get(key, []) or []:
            if isinstance(u, str) and u.startswith("http"):
                url_pool.append(u)
    url_pool = cap(list(dict.fromkeys(url_pool)), settings.max_url_pool)
    if not url_pool:
        return
    for u in url_pool:
        try:
            normal = await _fetch_normal_response(self, u)
            status, text = normal[0], str(normal[1] or "")
            headers = normal[2] if len(normal) > 2 else {}
            if engine is not None:
                await engine.process_url(u, status, text, headers, 0.0)
            else:
                from vulnclaw.ai.core import process_url_for_clues
                await process_url_for_clues(
                    u, status, text, headers, 0.0,
                    attack_status=None, attack_text=None, payload=None, waf_type=None,
                    session=self.session, target=self.target
                )
        except Exception as _ge:  # noqa: BLE001
            logger.debug(f"[ClueEngine] 线索生成 {u} 失败: {_ge}")


async def _persist_scan_memory(self):
    """S3.1: 扫描收尾——把本次关键发现写入 VectorMemory（跨会话学习）。

    下一次扫描对同指纹目标会自动召回（见 ReActAgent.run() 的 memory.recall）。
    """
    try:
        memory = getattr(self, "memory", None)
        if memory is None:
            return
        written = 0
        for f in getattr(self, "findings", None) or []:
            if not isinstance(f, dict):
                continue
            vuln_type = str(f.get("type", "") or "")
            if not vuln_type:
                continue
            await memory.add_experience(
                target=getattr(self, "target", ""),
                vuln_type=vuln_type,
                payload=str(f.get("payload", "") or ""),
                success=True,
                evidence=str(f.get("evidence", "") or "")[:500],
            )
            written += 1
        if written:
            logger.info(f"🧠 [ScanMemory] 写入 {written} 条扫描经验到 VectorMemory")
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"[ScanMemory] 写入失败（不影响扫描）: {exc}")


# ------------------------------------------------------------------
# ------------------------------------------------------------------
async def _run_multi_agent_dive(self):
    """A2.3: 主编排者——spawn 角色化子 Agent 并行深挖，共享黑板，父层只做分解与调度。

    A2.4: 竞争协作（enable_agent_race）——同一高价值参数派 2 个不同策略子 Agent，
          取先确认者（asyncio.wait FIRST_COMPLETED），避免重复成本。
    A2.5: 结果合并与冲突消解——按证据强度规则（severity 权重 + 证据长度 + payload/AI 判定）取强去重。
    """
    if not getattr(self, "_ai_enabled", True):
        logger.info("ℹ️ [MultiAgent] 纯引擎模式（AI 未配置），跳过")
        return
    candidates = self._collect_react_candidates()
    _react_funnel_bump(self, "candidates", len(candidates))
    if not candidates:
        logger.info("ℹ️ [MultiAgent] 无本地判定模糊参数，跳过")
        return
    from vulnclaw.ai.dispatcher import AGENT_ROLES, Blackboard, ReActAgent

    max_params = int(settings.multi_agent_max_params)
    max_iters = int(settings.multi_agent_max_iterations)
    per_budget = float(settings.react_dive_budget)
    race = bool(settings.enable_agent_race)
    roles = [r for r in ("analysis", "verify") if r in AGENT_ROLES]

    logger.info(
        f"🤝 [MultiAgent] 编排启动：{len(candidates)} 个候选，角色 {roles}，"
        f"竞争模式={race}，每角色 ≤{max_iters} 轮"
    )
    blackboard = Blackboard()
    total_merged = 0
    _react_funnel_bump(self, "dive_entered", 1)
    for param in candidates[:max_params]:
        try:
            agents = [
                ReActAgent(self.target, self.session, max_iterations=max_iters,
                           focus_param=param, role=r, blackboard=blackboard)
                for r in roles
            ]
            _react_funnel_bump(self, "agents_spawned", len(agents))
            for a in agents:
                if getattr(self, "memory", None) is not None:
                    a.memory = self.memory

            if race and len(agents) > 1:
                tasks = [asyncio.create_task(a.run()) for a in agents]
                done, pending = await asyncio.wait(
                    tasks, timeout=per_budget, return_when=asyncio.FIRST_COMPLETED
                )
                for t in pending:
                    t.cancel()
                if pending:
                    await asyncio.gather(*pending, return_exceptions=True)
                reports = []
                for t in done:
                    try:
                        if not t.cancelled() and not t.exception():
                            reports.append(t.result())
                    except Exception:  # noqa: BLE001
                        continue
            else:
                results = await asyncio.gather(*[a.run() for a in agents], return_exceptions=True)
                reports = [r for r in results if isinstance(r, dict)]

            _react_funnel_bump(self, "agent_reports", len(reports))
            raw_findings = []
            for rep in reports:
                raw_findings.extend((rep or {}).get("vulnerabilities") or [])
            merged_findings = self._resolve_agent_conflicts(raw_findings)
            total_merged += self._merge_react_findings({"vulnerabilities": merged_findings}, param)
        except asyncio.TimeoutError:
            logger.warning(f"⏰ [MultiAgent] 参数 {param} 编排超时（{per_budget:.0f}s），跳过")
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"⚠️ [MultiAgent] 参数 {param} 编排异常: {exc}")
    logger.info(f"🤝 [MultiAgent] 编排完成：合入 {total_merged} 个 finding")


def _resolve_agent_conflicts(self, findings: List[Dict]) -> List[Dict]:
    """A2.5: 多 Agent 结果合并与冲突消解——同 url+type+param 取证据更强者。

    证据强度 = severity 权重 × 100 + 证据文本长度（上限 300）/10 + payload(20) + AI 判定(10)。
    """
    sev_weight = {
        "critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0,
        "严重": 4, "高": 3, "中": 2, "低": 1,
    }
    best: Dict[tuple, tuple] = {}
    for f in findings or []:
        if not isinstance(f, dict) or not f.get("type"):
            continue
        key = (
            str(f.get("url", "")),
            str(f.get("type", "")).lower(),
            str(f.get("parameter", "")),
        )
        score = sev_weight.get(str(f.get("severity", "")).lower(), 0) * 100
        score += min(len(str(f.get("evidence", "") or "")), 300) / 10
        if f.get("payload"):
            score += 20
        if f.get("ai_verdict"):
            score += 10
        prev = best.get(key)
        if prev is None or score > prev[0]:
            best[key] = (score, f)
    return [v for _, v in best.values()]
async def _execute_cve_scan(self, task: Dict) -> Optional[Dict]:
    """Z1.2：按 CVE 索引命中的模板 ID 跑 nuclei 专项扫描，命中经 AI 过滤后入报告。

    数据腿闭环的"注入检出"端：只跑索引锁定的高危 CVE 模板（-id），
    避免全量 tag 扫描的盲区；nuclei 缺失/失败静默降级，不误报。
    """
    target = task.get("target", self.target)
    cve_ids = task.get("cve_ids") or []
    if not cve_ids:
        return None
    try:
        from vulnclaw.modules.vuln_scanner import run_nuclei_async, verify_nuclei_with_ai_async
        logger.info(
            f"🎯 [CVE任务] 执行 CVE 专项扫描: {len(cve_ids)} 个模板 "
            f"({','.join(str(c)[:20] for c in cve_ids[:5])}...) target={target}"
        )
        # (This function has already returned early for empty cve_ids, the condition here is an explicit guard left for future reuse.)
        _tech = list((getattr(self, "_recon_brief", {}) or {}).get("tech_stack", []) or [])
        _wf = ""
        if not cve_ids:
            try:
                from vulnclaw.modules.vuln_scanner.cve_nuclei import pick_workflow
                _wf = pick_workflow(_tech)
            except Exception:  # noqa: BLE001
                audit_suppressed()
        results = await asyncio.wait_for(
            run_nuclei_async(
                target, severity="critical,high", timeout=120,
                template_ids=cve_ids, tech_stack=_tech, workflow=_wf or None,
            ),
            timeout=150,
        )
        # 2026-11-19：登记原始命中（含 0 命中——"跑过且干净"也是一条结论），
        # 让同目标的暴露面引擎能复用这次运行（core/tool_hit_index.py）。
        try:
            from vulnclaw.core.tool_hit_index import record_hits
            from vulnclaw.modules.vuln_scanner.cve_nuclei import last_nuclei_quality
            record_hits("nuclei", target, results,
                        degraded=last_nuclei_quality().get("degraded", True))
        except Exception as _ix_exc:  # noqa: BLE001 - 索引故障不得中断任务
            logger.debug(f"[CVE任务] 工具命中索引登记失败: {_ix_exc}")
        if not results:
            logger.info(f"🎯 [CVE任务] 未命中（{len(cve_ids)} 个 CVE 模板均无匹配）")
            return None
        from vulnclaw.core.tool_triage import should_land, tool_finding
        from vulnclaw.modules.vuln_scanner.verify_ai import attach_leak_content_evidence, leak_gate_blocks
        for item in await attach_leak_content_evidence(
                await verify_nuclei_with_ai_async(results, target), target):
            # 工具命中一律落库（口径见 core/tool_triage.py）：AI 表态只改 ai_triage/severity，
            # 不决定是否入报告。旧实现按 ai_verdict != "真实漏洞" 丢弃，AI 缺席即全丢。
            if not should_land(item):
                continue
            # P2-7 G4（fp_gate）：泄露类命中须有内容取证，纯路径枚举不落漏洞账。
            if leak_gate_blocks(item):
                continue
            finding = tool_finding(
                item, target, source="cve_index_nuclei", type_prefix="CVE")
            ftype = str(finding.get("type") or "")
            if self._dedup_key({"url": finding.get("url"), "type": ftype}) in self._seen_ut:
                continue
            try:
                from vulnclaw.deepsec.poc_generator import build_cve_poc
                cve_id = item.get("template") or item.get("info") or ""
                poc = await build_cve_poc(cve_id, finding=item)
                finding["reproduce_cmd"] = poc.get("nuclei_cmd", "")
                finding["poc"] = poc.get("poc_script", "")
                finding["cve_poc"] = poc
            except Exception as pe:  # noqa: BLE001
                logger.debug(f"🎯 [CVE任务] PoC 生成跳过: {pe}")
            self._add_finding(finding)
            if hasattr(self, "_nuclei_findings"):
                self._nuclei_findings += 1
    except asyncio.TimeoutError:
        logger.warning("🎯 [CVE任务] nuclei 专项扫描超时，跳过")
    except Exception as e:  # noqa: BLE001
        logger.warning(f"🎯 [CVE任务] 执行异常（不影响主流程）: {e}")
    return None


# The derive_facts of business invariants rely on identifying applicable invariants (core/business_invariants.py:1185) through amounts/tickets and literals in the query.
_QUERY_SENSITIVE_ENGINES = frozenset({"idor", "business_probe"})

_IDOR_PROBE_PARAM = "id"


def _needs_endpoint_query(engine_name: str) -> bool:
    """该目标级引擎是否需要**带 query** 的端点池（依据见 _QUERY_SENSITIVE_ENGINES 注释）。"""
    return str(engine_name or "").strip().lower() in _QUERY_SENSITIVE_ENGINES


def _global_scan_endpoints(orch, *, keep_query: bool = False, id_param: str = "") -> List[str]:
    """收集 recon 阶段发现的所有端点 URL，供全局（目标级）引擎精准探测。

    框架升级：此前全局引擎只拿到根 target，导致路径级漏洞（/redirect、/cors、
    /.env 等）对全局引擎不可见。现在把已发现端点（js_endpoints/apis/found_dirs）
    归一化后一并传入，新增/改造的全局引擎可据此逐端点探测。

    :param keep_query: False（默认，保持历史行为）⇒ 剥掉 query 只留 path，按路径去噪；
        True ⇒ 保留 query，只对**判定判据在 query 里**的引擎开放（见 _QUERY_SENSITIVE_ENGINES）。
        保留时仍按整串去重，故同一 path 上的两种 query 只会活一条（上游 core.utils.endpoint_key
        不含 query，同一 (scheme, host, path) 只能留一个代表 URL —— 这是上游天花板，本层不修）。

    :param id_param: 仅 keep_query=True 且调用方显式给出时生效 —— 对池内**无 query** 的端点补一个
        `?<id_param>=1` 探针形（判据见 _QUERY_SENSITIVE_ENGINES 注释与 phases_taskgen.py:2349
        的 crawl_noparam_idor 补派：IDOREngine.scan() 的 _extract_id_params 只从 query/路径数字
        提取参数，池内 /idor 这类端点 params 恒为空 ⇒ 不补 query 则参数级 IDOR 检测整体丢失）。
        默认空串 ⇒ 行为与历史逐字一致（test_detection_line1.py 的默认调用不受影响）。
    """
    base = str(getattr(orch, "target", "")).rstrip("/")
    brief = getattr(orch, "_recon_brief", None) or {}
    out: List[str] = []
    for key in ("js_endpoints", "apis", "found_dirs", "crawled_endpoints", "ws_endpoints"):
        for u in brief.get(key, []) or []:
            if isinstance(u, dict):
                u = u.get("url") or ""
            if not isinstance(u, str) or not u:
                continue
            if u.startswith("http") or u.startswith("ws"):
                _u = u
                if keep_query and id_param and "?" not in _u:
                    _u = _u + "?" + id_param + "=1"
                out.append(_u.rstrip("/") if keep_query else _u.split("?")[0].rstrip("/"))
            elif u.startswith("/"):
                _abs = base + u
                if keep_query and id_param and "?" not in _abs:
                    _abs = _abs + "?" + id_param + "=1"
                out.append(_abs.rstrip("/") if keep_query else _abs.split("?")[0].rstrip("/"))
    return list(dict.fromkeys(out)) or [base]


def _check_only_global_pairs(orch) -> List[Tuple[str, str]]:
    """check()-only 引擎的全局兜底探测对：[(完整URL含query, 参数名), ...]。

    2026-10-19：SSTI/SQLi/CMDI/NoSQL/RFI 等注入族引擎只实现了 `check()`（参数级范式），
    未覆写 `scan` ⇒ 全局路径调 `engine.scan` 命中 `BaseEngine.scan` 的 `return []`，
    **恒零产出**。兜底：从 recon 端点（与 `_global_scan_endpoints` 同源，但**保留 query**）
    解析 query 参数，逐 (url, param) 交给 `engine.check`。铁律：无 query 参数的端点
    直接跳过 —— **绝不猜参数**（猜参数是 check 范式任务生成器的职责，不是兜底的）。
    上限：端点数 ≤ settings.global_check_max_endpoints，
    每端点参数数 ≤ settings.global_check_max_params_per_endpoint（防风暴）。
    """
    base = str(getattr(orch, "target", "")).rstrip("/")
    brief = getattr(orch, "_recon_brief", None) or {}
    from urllib.parse import urlsplit, parse_qsl
    max_eps = max(0, int(settings.global_check_max_endpoints))
    max_params = max(0, int(settings.global_check_max_params_per_endpoint))
    pairs: List[Tuple[str, str]] = []
    if max_eps == 0 or max_params == 0:
        return pairs
    seen_urls: set = set()
    # construction-16 (R163): crawled_endpoints first -- the cap takes the
    # first N by order; js/apis/found_dirs crowding the front pushed crawled
    # (carrying GT-dark endpoints) past the cap (R163: 9 pairs without /xxe).
    for key in ("crawled_endpoints", "js_endpoints", "apis", "found_dirs", "ws_endpoints"):
        for u in brief.get(key, []) or []:
            _dp: List[str] = []
            if isinstance(u, dict):
                _raw_dp = u.get("params")
                if isinstance(_raw_dp, (list, tuple, set)):
                    _dp = [str(_x) for _x in _raw_dp if isinstance(_x, str) and _x]
                u = u.get("url") or ""
            if not isinstance(u, str) or not u:
                continue
            if u.startswith("http") or u.startswith("ws"):
                full = u
            elif u.startswith("/"):
                full = base + u
            else:
                continue
            if full in seen_urls:
                continue
            seen_urls.add(full)
            try:
                _sp = urlsplit(full)
                if not _sp.query and not _dp:
                    continue
                params = [k for k, _ in parse_qsl(_sp.query, keep_blank_values=True)]
                # 2026-11-16: drop framework state tokens (__VIEWSTATE etc) here too --
                # URL query strings harvested from crawl/JS sources still carry ASP.NET
                # hidden-field names, and the check-only fallback consumed them before
                # the taskgen param gate could see them (r5 tail: login.aspx?__EVENTVALIDATION=payload probes).
                from vulnclaw.ai.orchestration.phases.phases_taskgen import _is_framework_state_param as _ifsp
                params = [k for k in params if not _ifsp(k)]
                params = [p for p in _dp if not _ifsp(p)] + params
                params = list(dict.fromkeys(params))
            except Exception:  # noqa: BLE001 - Bad URL is skipped directly
                continue
            # Truncate after removing duplicate parameter names to the limit (by URL appearance order)
            uniq_params = list(dict.fromkeys(params))[:max_params]
            for param in uniq_params:
                pairs.append((full, param))
            if len(seen_urls) >= max_eps:
                break
        if len(seen_urls) >= max_eps:
            break
    return pairs


async def _execute_artifact_scan(self, task: Dict) -> Optional[Dict]:
    """样本型引擎（`requires_artifact=True`）的生产者执行入口：把本地样本喂给离线静态引擎。

    与 `_execute_global_scan` 的关系是**委托**，不是复制：两者唯一的差别是
    "target 从哪来、是不是 URL"，而记账/去重/账本/指标/checkpoint 的语义**完全一致**。
    `re_static` / `mobile_static` 的签名是 `scan(self, target, session, **kwargs)`
    ⇒ 委托时多收 `authorities=` / `endpoints=` 无副作用（契约断言见
    tests/test_re_static_guard.py）。复制一份记账尾巴出来只会造出"两处必须同步改"
    的新缺陷面——本仓库已有 2026-09-19 那类双调用点不同步、被外层 except 吞成
    "全局扫描 xxx 失败"的事故（见 orchestrator.py 里那条事故备注）。

    ⚠️ 与目标型引擎的语义差别（写在这里，免得读者以为本函数也吃 URL）：
      ① `task["artifact"]` 是操作者在本机命令行 `--artifact` 给出的**本地文件路径**；
      ② 本函数**刻意不预检文件是否存在**——预检会让"路径不存在"绕过
         `_execute_global_scan` 的账本/指标记账，变成一次无声的空跑；交给引擎自己
         报 warning（re_static / mobile_static 都会）后走正常失败路径记账，才是可见的；
      ③ 全程不发任何网络请求。D2 目标域闸门（`_run_one_task`）对本任务**本来就会放行**
         ——实测 `_engine_task_target_allowed` 在 host 为空时直接放行（"目标无 host
         （相对路径，交由请求层判定）"），所以这里**不需要也不应该**加任何豁免
         （加豁免会让"样本任务误带 URL"绕过 D2）。双向行为由
         tests/test_re_static_guard.py 的两条 D2 测试钉住。
      ④ 硬保证 `task["target"]` 就是样本路径：否则 `_execute_global_scan` 的
         `task.get("target", self.target)` 会回落到**扫描 URL**，等于拿离线引擎去解析一个
         URL。这一条是本函数存在的唯一理由。
    """
    artifact = str(task.get("artifact") or task.get("target") or "").strip()
    if not artifact:
        # Producer missing path = taskgen defect, must be visible (not silent return)
        logger.warning(
            "样本扫描任务缺少 artifact 路径（artifact/target 均为空），已跳过: engine=%s",
            task.get("engine", "?"),
        )
        return None
    task["target"] = artifact
    return await _execute_global_scan(self, task)


async def _execute_global_scan(self, task: Dict) -> Optional[Dict]:
    engine_name = task.get("engine")
    target = task.get("target", self.target)
    engine = get_engine_by_name(engine_name)
    if not engine or not hasattr(engine, 'scan'):
        logger.debug(f"   ⚠️ 引擎 {engine_name} 无 scan 方法")
        return None
    # 2026-11-17 production fix: while the target-level failure breaker is
    # cooling down, every request short-circuits with [REQUEST-BREAKER] -> the
    # engine returns [] and the run is indistinguishable from 'no findings'
    # (live evidence: fast4 picked form_stored_xss inside a 60s cooldown and
    # silently produced zero). Wait the window out (bounded) before running.
    try:
        from vulnclaw.core.utils import http_breaker_remaining as _hbr
        _breaker_left = float(_hbr(str(target)) or 0.0)
        if _breaker_left > 0:
            _wait_s = min(_breaker_left + 1.0, 75.0)
            logger.info(
                f"   ⏳ [熔断等待] {target} 冷却剩余 {_breaker_left:.0f}s → 等 {_wait_s:.0f}s 后执行 {engine_name}"
                "（避免静默空转）")
            await asyncio.sleep(_wait_s)
    except Exception as _br_exc:  # noqa: BLE001 - breaker wait failure must not abort the engine
        logger.debug(f"[breaker-wait] 跳过: {_br_exc}")
    start = time.monotonic()
    _gc_ledger = None
    try:
        from vulnclaw.core.coverage import get_coverage_ledger

        _gc_ledger = get_coverage_ledger(target=str(target))
    except Exception:  # noqa: BLE001 - Accounting unavailability does not affect scanning
        _gc_ledger = None
    if settings.incremental_scan or getattr(self, "_resume_skip_done", False):
        _gkey = (engine_name, target, "")
        if _gkey in self._incremental_scanned:
            logger.info(f"   ⏭️ [增量] 已扫过全局引擎: {engine_name}")
            if _gc_ledger is not None:
                try:
                    _gc_ledger.record_skipped(str(target), engine_name, "incremental_already_scanned")
                except Exception:  # noqa: BLE001
                    pass
            return None
        self._incremental_scanned.add(_gkey)
        # ⇒ Engine exceptions/timeout will also be written into the 'completed' table of the checkpoint
        # ⇒ **This failed task will never be retried, and there will be no logs saying it was skipped**.
        _cp = getattr(self, "_checkpoint", None)
    else:
        # ⇒ When `settings.incremental_scan` is False (default value: `config/settings.py:508`
        #   `UnboundLocalError: cannot access local variable '_cp' where it is not associated with a value`。
        # ④ Log responsibility to the engine: `Global scan X failed: cannot access local variable '_cp'...`
        # **Same failure pattern** (exception is swallowed by the outer `except` as "Global scan X failed" and the entire batch of results is discarded).
        _cp = None
    _fallback_used = False
    try:
        _scan_overridden = any(
            "scan" in getattr(_cls, "__dict__", {})
            for _cls in type(engine).__mro__
            if _cls is not BaseEngine
        )
        if not _scan_overridden and hasattr(engine, "check"):
            results = []
            _fallback_used = True
            _pairs = _check_only_global_pairs(self)
            if not _pairs:
                ledger_emit("skipped", task_id=_tid(task), engine=engine_name,
                            target=str(task.get("target", "")), param=None,
                            source="phases_executor",
                            detail={"kind": "check_only", "reason": "starved_no_pairs"})
            for _url, _param in _pairs:
                _t0 = time.monotonic()
                try:
                    _normal = await _fetch_normal_response(self, _url)
                    # 2026-10-31 Fix (SSI/EL error page self-proving FN): Originally used `_baseline_unusable`
                    # Set 5xx baseline to (0,"",{}) to prevent engine from getting error page content =>
                    # Error pages with real content are normally issued; only transmission layer sentinel/empty content is set to empty baseline.
                    if _baseline_no_server_bytes(_normal):
                        _normal = (0, "", {})
                    _pq = _url.split("?", 1)[1] if "?" in _url else ""
                    _res = await asyncio.wait_for(
                        engine.check(
                            url=_url,
                            param=_param,
                            normal_resp=_normal,
                            parsed_query=_pq,
                            session=self.session,
                        ),
                        timeout=120,
                    )
                    self._total_engine_calls += 1
                    self._record_engine_metric(
                        engine_name, time.monotonic() - _t0, hit=bool(_res)
                    )
                    # 2026-12-10 construction-10 (R157 retrospective): per-pair ledger
                    # rows for check()-only engines. Previously bare-target only --
                    # GT reconcile could not tell whether el_injection/xpath_injection
                    # actually probed /el/expr /xpath (reached stuck False despite the
                    # 9-pair fallback running). Asset = probe URL path.
                    try:
                        from urllib.parse import urlparse as _cop
                        _copath = (_cop(_url).path or "").lower()
                        if False:  # 2026-12-11 R10: per-pair 落账与外层整批汇总双记账
                            # （test_check_only_global_fallback 契约：整批一行
                            #   record_run(_TARGET, engine, findings=N)；R164 的
                            #   failed-pair 可见性由外层 record_run(findings=0) 兜住）
                            from vulnclaw.core.coverage import get_coverage_ledger as _cogcl
                            _cogcl(target=str(getattr(self, "target", "") or "")).record_run(
                                _url.split("?")[0], engine_name,
                                findings=1 if _res else 0,
                                duration=round(time.monotonic() - _t0, 3),
                            )
                    except Exception:  # noqa: BLE001 - per-pair accounting must not break probes
                        pass
                    if _res:
                        _res.setdefault("engine", engine_name)
                        _res.setdefault("parameter", _param)
                        _res.setdefault("url", _url)
                        results.append(_res)
                except asyncio.TimeoutError:
                    self._record_engine_metric(
                        engine_name, time.monotonic() - _t0, hit=False, timeout=True
                    )
                    # As of 2026-10-24, ledger: check-only mode timeout for single parameter (check() only implements parameter-level pattern,
                    # Unfinished parameter = failure, not "no issue").
                    ledger_emit("failed", task_id=_tid(task), engine=engine_name,
                                target=_url, param=_param, source="phases_executor",
                                detail={"kind": "check_only", "reason": "check_timeout"})
                except Exception as _e:  # noqa: BLE001 - Single parameter failure does not bring down the batch
                    self._record_engine_metric(
                        engine_name, time.monotonic() - _t0, hit=False, error=True
                    )
                    # construction-17 (R164): failed pairs also land endpoint rows --
                    # otherwise a probe-exception endpoint (e.g. /xxe?xml=) is
                    # invisible in the ledger and GT reconcile misreads it as
                    # "never tested".
                    try:
                        from urllib.parse import urlparse as _cop2
                        _cop2p = (_cop2(_url).path or "").lower()
                        if False:  # 2026-12-11 R10: 同上，per-pair record_failed 与
                            # 整批 record_run(findings=0) 契约冲突，禁用
                            from vulnclaw.core.coverage import get_coverage_ledger as _cogcl2
                            _cogcl2(target=str(getattr(self, "target", "") or "")).record_failed(
                                _url.split("?")[0], engine_name, str(_e)[:120]
                            )
                    except Exception:
                        pass
                    logger.debug(f"   ⚠️ check 兜底 {engine_name} {_param}@{_url} 失败: {_e}")
                    ledger_emit("failed", task_id=_tid(task), engine=engine_name,
                                target=_url, param=_param, source="phases_executor",
                                detail={"kind": "check_only", "reason": "check_error",
                                        "error": str(_e)[:200]})
            if _pairs:
                logger.info(
                    f"   🔎 check()-only 兜底 {engine_name}: {len(_pairs)} 个 (url,param) 对"
                )
        elif engine_name == "info_leak":
            max_paths = task.get("max_paths", settings.max_paths)
            results = await engine.scan(target, self.session, max_paths=max_paths,
                                        authorities=_scan_authorized_hosts(self),
                                        endpoints=_global_scan_endpoints(self))
        elif engine_name == "cross_subdomain":
            # 2026-11-16 q3 fix-2: narrow passthrough -- the generic branch
            # below strips every task key except authorities/endpoints, but
            # this engine's scan() is evidence-bundle gated
            # (cross_subdomain_engines.py:113-120) and consumes only the
            # cross_subdomain_evidence bundle produced at taskgen (subdomain-
            # task path). Only this key is forwarded; a task without it stays
            # fail-closed ([]).
            _csd_bundle = task.get("cross_subdomain_evidence")
            if isinstance(_csd_bundle, dict) and _csd_bundle.get("wildcard_probe_enabled"):
                # 2026-11-16 wildcard_probe wiring: taskgen flags the bundle
                # offline; the single random-label lookup happens here at
                # runtime where network access exists. Resolution success
                # => wildcard record => the engine downgrades the family.
                try:
                    import secrets as _secrets
                    import socket as _socket
                    _shost = str(_csd_bundle.get("source_host") or "").strip().lower()
                    _labels = [p for p in _shost.split(".") if p]
                    if len(_labels) >= 2:
                        _probe = _secrets.token_hex(8) + "." + ".".join(_labels[-2:])
                        try:
                            _ans = await asyncio.to_thread(_socket.gethostbyname_ex, _probe)
                            _resolved = bool(_ans[2])
                        except OSError:
                            _resolved = False
                        if _resolved:
                            _csd_bundle = dict(_csd_bundle)
                            _csd_bundle["wildcard_probe"] = {
                                "host": ".".join(_labels[-2:]),
                                "resolved": True,
                            }
                except Exception as _wp_err:  # noqa: BLE001 - probe failure keeps the bundle unchanged
                    logger.debug(f"cross_subdomain wildcard probe skipped: {_wp_err}")
            results = await engine.scan(
                target, self.session,
                authorities=_scan_authorized_hosts(self),
                cross_subdomain_evidence=_csd_bundle)
        else:
            # 2026-11-17 fix: compute the endpoint list once (the previous
            # edit referenced a non-existent local `endpoints` -> NameError
            # killed every generic global scan call).
            _global_eps = _global_scan_endpoints(
                self, keep_query=_needs_endpoint_query(engine_name),
                id_param=(_IDOR_PROBE_PARAM
                          if str(engine_name).strip().lower() == "idor"
                          else ""))
            results = await engine.scan(target, self.session,
                                        authorities=_scan_authorized_hosts(self),
                                        endpoints=_global_eps,
                                        deadline=time.monotonic() + 600.0,
                                        form_fields=(getattr(self, "_recon_brief", None) or {}).get("forms", []),
                                        # 2026-11-17: pass EVERY crawled endpoint (the engines cap
                                        # their own page count) -- slicing to 3 starved the
                                        # Comments.aspx form page out of the POST chain.
                                        form_pages=([self.target]
                                                    + list((getattr(self, "_recon_brief", None) or {}).get("form_actions", []) or [])
                                                    + list(_global_eps or [])[:12])[:14])
        # Engine must return successfully before marking as completed (failure goes to the next except, do not write checkpoint => retryable in the next round)
        if _cp is not None:
            try:
                _cp.mark_task_done(engine_name, target, "")
            except Exception:  # noqa: BLE001 - Failing to mark should not affect scanning
                audit_suppressed()
        _g_starve = ""
        try:
            _g_starve = _evidence_starve_reason(target)
        except Exception:  # noqa: BLE001 - Criterion exception does not affect scanning
            audit_suppressed()
        if results:
            for r in results:
                if self._dedup_key(r) not in self._seen_ut:
                    if isinstance(r, dict):
                        try:
                            r["chain_info"] = annotate_chain_info(r, target, str(r.get("parameter", "") or "")).get("chain_info")
                        except Exception:  # noqa: BLE001
                            audit_suppressed()
                    _mark_echo_technical_proof(r)
                    self._add_finding(r, engine_name)
                    # P0-1: Findings in global scanning paths must also enter the validation queue.
                    if isinstance(r, dict) and not _g_starve:
                        try:
                            self._pending_verify.append(r)
                            self._funnel_bump("queued_for_verify")
                            await self._stream_notify_pending(1)
                            logger.debug(f"   ✅ {engine_name} finding 已入验证队列: {r.get('type')}")
                        except Exception as _qe:  # noqa: BLE001 - Failure to enqueue does not affect scanning
                            logger.debug("   [StreamVerify] 全局 finding 入队失败（不影响 finding）: %s", _qe)
                    logger.info(f"   🌐 {engine_name} 发现: {r.get('type')}")
                    if engine_name == "business_logic":
                        self._business_findings += 1
                    elif engine_name == "api_version_diff":
                        self._api_version_findings += 1
                    elif engine_name == "request_smuggling":
                        self._smuggling_findings += 1
                    elif engine_name == "http2_ws":
                        self._http2_ws_findings += 1
                    elif engine_name == "cache_poison":
                        self._cache_poison_findings += 1
                else:
                    self._funnel_bump("dropped", 1, "dedup_seen_ut")
                    logger.info(f"   ♻️ {engine_name} 命中被 (url,type) 去重挡下: {r.get('type')}")
        if not _fallback_used:
            self._record_engine_metric(engine_name, time.monotonic() - start, hit=bool(results))
        # 2026-12-11 R10 fix: per-pair 落账已禁用（见上方 if False 块），兜底与
        # 常规引擎统一走这里：整批一行汇总 record_run（=2026-10-19 契约）。
        if _gc_ledger is not None:
            try:
                if _g_starve and not _fallback_used:
                    _gc_ledger.record_skipped(str(target), engine_name, _g_starve)
                    _mark_be = getattr(self, "_mark_budget_exhausted", None)
                    if _mark_be is not None:
                        try:
                            _mark_be(_g_starve)
                        except Exception:  # noqa: BLE001 - End-of-job marker does not affect scanning
                            pass
                elif not _g_starve:
                    _gc_ledger.record_run(str(target), engine_name,
                                          findings=len(results or []),
                                          duration=round(time.monotonic() - start, 3))
                    # 2026-12-09 施工⑥：global_scan 结果级资产落账。
                    # 此前只记裸基址一行——GT 对账答不出「注入端点上注入引擎跑没跑」
                    # （R152 实测 /graphql /crlf 引擎在跑但账本 reached=False）。
                    # findings 的 url 是真实命中点；confirmed 端点至少可见 ran 引擎名单。
                    try:
                        # 2026-12-11 R10: 结果级补行只补**与基址 path 不同**的端点
                        # （finding url==target 时 path==基址 path，再记一行 = 同点双记账）
                        from urllib.parse import urlparse as _bup0
                        _seen_ep: set = {(_bup0(str(target)).path or "/").lower()}
                        # 2026-12-11 R10: check()-only 兜底已由上方基址行汇总
                        # （2026-10-19 契约），结果级再记一行 (search,1) 即双记账
                        for _gr in (() if _fallback_used else (results or [])):
                            if not isinstance(_gr, dict):
                                continue
                            _gu = str(_gr.get("url") or "")
                            if not _gu:
                                continue
                            from urllib.parse import urlparse as _gup
                            try:
                                _gp = (_gup(_gu).path or "").lower()
                            except Exception:  # noqa: BLE001 - 单行 path 解析失败跳过该行不阻断落账
                                continue
                            if not _gp or _gp in _seen_ep:
                                continue
                            _seen_ep.add(_gp)
                            _gc_ledger.record_run(str(_gu.split("?")[0]), engine_name,
                                                  findings=1,
                                                  duration=round(time.monotonic() - start, 3))
                    except Exception:  # noqa: BLE001 - 结果级落账失败不影响主账
                        pass
            except Exception:  # noqa: BLE001 - Failure to account does not affect scanning
                pass
    except Exception as e:  # noqa: BLE001
        self._record_engine_metric(engine_name, time.monotonic() - start, hit=False, error=True)
        ledger_emit("failed", task_id=_tid(task), engine=engine_name,
                    target=str(target), param=task.get("param"), source="phases_executor",
                    detail={"kind": "global_scan", "error": str(e)[:200]})
        logger.warning(f"全局扫描 {engine_name} 失败: {e}")
        if _gc_ledger is not None:
            try:
                _gc_ledger.record_failed(str(target), engine_name, str(e)[:200])
            except Exception:  # noqa: BLE001
                pass
    return None
def _baseline_unusable(resp) -> bool:
    """基线是否**不可用**（非 200 / 空文本 / 形态不对）。

    2026-09-21 坏基线修复配套判据：不可用的基线绝不能参与"响应差异"比较，
    否则会算出 length_diff≈巨大 ⇒ diff≈1.0 ⇒ 全站"疑似"误报。
    """
    try:
        status = int(resp[0] or 0)
        text = str(resp[1] or "")
    except Exception:  # noqa: BLE001 - Incorrect form is always considered unavailable
        return True
    return status != 200 or not text.strip()


def _baseline_no_server_bytes(resp) -> bool:
    """基线是否**压根没拿到服务端字节**（传输层失败 / 控制面哨兵 / 空正文）。

    与 `_baseline_unusable` 的分工（2026-10-31）：
    - `_baseline_unusable` 回答"这份基线能不能参与长度/内容差异比较"——非 200 一律
      不可比（差分会把 404/500 页与攻击响应算出巨大 length_diff ⇒ 满地疑似误报），
      该语义被 `tests/test_core_imports.py::test_bad_baseline_never_produces_diff` 钉死。
    - 本函数回答"这份基线里到底有没有服务端输出"——**非 200 但有真实正文的报错页
      是货真价实的服务端字节**，不能抹掉。

    为什么必须区分：SSI / EL / XPath / 报错注入这类端点**裸 GET 就返回 5xx 报错页**，
    报错页里的引擎特征串（如 `[an error occurred while processing this directive]`、
    `javax.el.ELException`）正是唯一证据源。原实现在 check-only 兜底里用
    `_baseline_unusable` 判定后把整份基线抹成 `(0,"",{})` ⇒ 引擎拿到空基线 ⇒
    "错误页自证"分支结构性不可达（8791 `/api/ssi`、`/api/el` 长期 FN 的根因）。
    """
    if resp is None:
        return True
    try:
        status = int(resp[0] or 0)
        text = str(resp[1] or "")
    except Exception:  # noqa: BLE001 - Incorrect form is always considered to have no bytes
        return True
    if is_transport_sentinel(status, text):
        return True
    return not text.strip()
def _cache_normal_response(self, target: str, resp) -> None:
    """写入基线响应并**同步打时间戳**（2026-10-20 D1/D2 统一写入口）。

    事故：`_normal_responses` 有 4 个写点，只有 `_fetch_normal_response` 会顺手写
    `_normal_responses_ts`；phases_recon 两处与 dag/executor 一处写完就收工，TTL 侧读到
    ts=0 ⇒ age≈1.79e9s ⇒ 恒 stale ⇒ 每个任务都重拉同一份基线（R12 日志 1086 条 ♻️ vs 466 条
    正常基线，日志文本「♻️ 基线过期（age=1792445435s, ttl=300s）」）。统一到本函数后，
    任何写点都必然带 ts。

    兼容只带 `_normal_responses` 的轻量桩（tests/test_memory_feedback.py::_ReconSelf 等）：
    ts 字典缺失时按需创建，不抛 AttributeError。
    """
    ts_map = getattr(self, "_normal_responses_ts", None)
    if not isinstance(ts_map, dict):
        ts_map = {}
        self._normal_responses_ts = ts_map
    self._normal_responses[target] = resp
    self._normal_responses_ts[target] = time.time()
    # Good baseline covers 'unavailable' conclusion => remove negative cache tag (otherwise it will skip re-fetching within TTL).
    unusable_map = getattr(self, "_normal_responses_unusable", None)
    if isinstance(unusable_map, dict):
        unusable_map.pop(target, None)


# ============================================================
# ============================================================
# Incident background (6th round 8090 test): per-host HTTP budget of 2500 exhausted at 16:41:13, after which each
_STARVE_BUDGET = "evidence_starved:budget"
_STARVE_BREAKER = "evidence_starved:breaker"
_STARVE_KILLSWITCH = "evidence_starved:killswitch"
_STARVE_EGRESS = "evidence_starved:egress"
# Blind bet/time blind bet may still hit; treating it as hunger may mistakenly kill real detection (profit does not outweigh risk).
_STARVE_PREFIX_REASON = (
    ("[REQUEST-BUDGET]", _STARVE_BUDGET),
    ("[REQUEST-BREAKER]", _STARVE_BREAKER),
    ("[REQUEST-KILLSWITCH]", _STARVE_KILLSWITCH),
    ("Blocked by egress/", _STARVE_EGRESS),
)


def _evidence_starve_reason(target: str, normal_resp=None) -> str:
    """本轮该 target 是否**拿不到服务端字节**；返回原因键，健康返回 ""。

    判定顺序即信息量优先级（预算计数只增不减 ⇒ 一旦耗尽整轮不可恢复，是最强解释）。
    normal_resp 只取其正文前缀，用于识别『基线本身就是控制面自述文本』这一形态。
    """
    try:
        if http_budget_exhausted(str(target)):
            return _STARVE_BUDGET
    except Exception:  # noqa: BLE001 - Accounting criterion does not affect scanning
        pass
    try:
        body = ""
        if normal_resp is not None:
            if isinstance(normal_resp, dict):
                body = str(normal_resp.get("text") or "")
            else:
                body = str((normal_resp[1] if len(normal_resp) > 1 else "") or "")
        body = body.lstrip()
        for _prefix, _reason in _STARVE_PREFIX_REASON:
            if body.startswith(_prefix):
                return _reason
    except Exception:  # noqa: BLE001
        pass
    try:
        if http_breaker_tripped(str(target)):
            return _STARVE_BREAKER
    except Exception:  # noqa: BLE001
        pass
    return ""


#
# Incident (6th round 8090 test): after the per-host HTTP budget was exhausted at 16:41:13, the original implementation only
#
_BUDGET_EXHAUSTED_REASON = "budget_exhausted:per_host_http_budget"

#: 收尾窗口准入闸门的软/硬两档门槛（priority < 门槛 的新任务被拒收）
_ADMISSION_SOFT_MIN_PRIORITY = 7
_ADMISSION_HARD_MIN_PRIORITY = 99


def _maybe_close_admission(orch) -> None:
    """按墙钟剩余关闭动态入队闸门（软关 → 硬关），幂等、异常不抛出。

    依据（实测，非推测）：testasp 2400s 墙钟 drain 模式下，scan 阶段 812s 内
    pending 从 48 涨到 99（生产速度 > 消费速度）⇒ verify 只拿到几十秒 ⇒ 召回 0。
    所以临近收尾必须**停止接新活**，让队列收敛，而不是继续无限续命。

    两档：
      · 剩余 ≤ tail（收尾预留）   ⇒ 软关：只放行 priority>=7（高价值跟进/复核）；
      · 剩余 ≤ max(30, tail*0.5)  ⇒ 硬关：只放行哨兵与受保护任务。
    _wall_deadline_ts==0（不限墙钟）时什么也不做，逐位保持旧行为。
    """
    try:
        _wall = float(getattr(orch, "_wall_deadline_ts", 0.0) or 0.0)
        if _wall <= 0:
            return
        _q = getattr(orch, "task_queue", None)
        if _q is None or not hasattr(_q, "close_admission"):
            return
        _tail = float(getattr(orch, "_wall_tail_s", 0.0) or 0.0)
        _left = _wall - time.time()
        if _left <= max(30.0, _tail * 0.5):
            _q.close_admission("wall_tail_hard", min_priority=_ADMISSION_HARD_MIN_PRIORITY)
        elif _left <= _tail:
            _q.close_admission("wall_tail_soft", min_priority=_ADMISSION_SOFT_MIN_PRIORITY)
    except Exception:  # noqa: BLE001 - 闸门是收尾优化，失败不得影响执行
        audit_suppressed()


_BUDGET_CORE_GRACE_MAX_TASKS = 64


def _mark_budget_exhausted(self, starve_reason: str) -> bool:
    """命中**全局 per-host 预算耗尽** ⇒ 置实例收尾标志；返回是否首次置位。

    只认 `_STARVE_BUDGET`：预算计数只增不减 ⇒ 对同一 target 的后续请求必然同样被拦，
    继续派发只会产出『基线=哨兵正文』的假 ran/0。
    其余哨兵（breaker/killswitch/egress）与 dedup 是瞬时/请求级拦截，**不得**当收尾条件。
    """
    try:
        if str(starve_reason or "") != _STARVE_BUDGET:
            return False
        if getattr(self, "_budget_exhausted_global", False):
            return False
        self._budget_exhausted_global = True
        logger.warning(
            "   🧯 [预算耗尽] 全局 per-host HTTP 预算已耗尽 ⇒ 本轮提前收尾；"
            "剩余任务记 coverage=skipped(budget_exhausted)，不再以 (0,哨兵) 基线伪造 ran/0"
        )
        return True
    except Exception:  # noqa: BLE001 - End-of-job marker does not affect scanning
        return False


async def _sweep_budget_exhausted_tasks(self) -> int:
    """把队列里**尚未执行**的任务记 skipped(budget_exhausted) 并出队。

    幂等：`_budget_swept` 在第一个 await 之前同步置位 ⇒ 多 worker 同时命中只扫一次。
    2026-11-12 层C：核心攻击引擎（core/utils.py _CORE_ATTACK_ENGINES）在保底池
    仍有份额时不砍 —— 用 retry_task 放回堆，由 worker 的宽限轮继续派发，
    避免「预算耗尽整批判死」把 43.5s 探针能抓到的真洞在完整扫描里漏掉。
    保底份额耗尽后不再救回 ⇒ 有界收敛；retry 失败一律 complete_task 兜底，
    绝不让 _pending_tasks 悬挂（b310 40min 僵死教训）。
    返回本轮处理条数。
    """
    if getattr(self, "_budget_swept", False):
        return 0
    self._budget_swept = True
    swept = 0
    rescued = []
    q = getattr(self, "task_queue", None)
    if q is None:
        return 0
    try:
        from vulnclaw.core.utils import http_budget_exhausted as _hbe
    except Exception:  # noqa: BLE001 - suppression kept during the English-only comment cleanup; the original reason is archived in the cleanup log
        _hbe = None
    while True:
        try:
            full = await q.get_next_full()
        except Exception:  # noqa: BLE001 - Queue exception => stop scanning (recorded ones retained)
            break
        if full is None:
            break
        try:
            task_id, task = full
        except Exception:  # noqa: BLE001
            break
        if isinstance(task, dict) and task.get("__done_sentinel__") is True:
            break
        if not isinstance(task, dict):
            task = {}
        target = str(task.get("target") or "")
        engine = str(task.get("engine") or "unknown")
        _floor_ok = False
        if _hbe is not None:
            try:
                _floor_url = target or str(getattr(self, "target", "") or "")
                _floor_ok = bool(_hbe(_floor_url) and not _hbe(_floor_url, engine))
            except Exception:  # noqa: BLE001 - floor probe failure means the floor is exhausted
                _floor_ok = False
        if _floor_ok:
            rescued.append(task_id)
            continue
        try:
            from vulnclaw.core.coverage import get_coverage_ledger as _gcl
            _lg = _gcl(target=target)
            if _lg is not None:
                _lg.record_skipped(target, engine, _BUDGET_EXHAUSTED_REASON)
        except Exception:  # noqa: BLE001 - Failure to account does not affect cleanup
            pass
        # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
        _ledger_skipped(task_id, task, "deadline_exhausted", "budget_sweep",
                        sweep_reason=_BUDGET_EXHAUSTED_REASON)
        try:
            await q.complete_task(task_id, success=False)
        except Exception:  # noqa: BLE001
            pass
        swept += 1
    if rescued:
        _retry = getattr(q, "retry_task", None)
        for _tid in rescued:
            if _retry is not None:
                try:
                    await _retry(_tid)
                    continue
                except Exception:  # noqa: BLE001 - retry_task is optional on substitute queues
                    pass
            # Substitute must have retry_task or retry error => must complete_task as a fallback,
            # Otherwise _pending_tasks hangs => is_drained always False => b310 hangs.
            try:
                await q.complete_task(_tid, success=False)
            except Exception:  # noqa: BLE001 - complete_task fallback must not mask the sweep result
                pass
    self._rescued_core_tasks = len(rescued)
    self._budget_skipped_tasks = int(getattr(self, "_budget_skipped_tasks", 0) or 0) + swept
    if swept:
        logger.warning(
            f"   🧯 [预算耗尽] 剩余 {swept} 个任务已记 skipped(budget_exhausted)"
        )
    if self._rescued_core_tasks:
        logger.warning(
            f"   🧯 [预算保底] 保留 {self._rescued_core_tasks} 个核心引擎任务继续派发"
        )
    return swept


async def _fetch_normal_response(self, target: str, force: bool = False):
    """拉取基线响应并写入缓存（single-flight）。

    2026-09-21 重写（坏基线修复）：原实现有两处致命——
      ① 请求失败/异常时**伪造 `(200, "", {})` 并落缓存**；
      ② 写缓存时"已存在就不覆盖"。
    两者叠加 ⇒ 一次早期的限流/WAF 页会被缓存**整个扫描周期**，之后所有 diff 类引擎都在跟
    错基线比（实测：真基线 3496B 且逐字节稳定、连不带 Cookie 都同 sha，引擎却报 diff 0.9857，
    并产出多条"疑似"误报）。
    现在：失败**不落缓存**（返回 `(0,"",{})` 明确不可用，后续任务会重试）；只有可用基线才
    缓存并记时间戳；`force=True` 时覆盖旧值（供 TTL 老化/坏基线自愈）。
    """
    if not hasattr(self, "_normal_resp_inflight"):
        self._normal_resp_inflight = {}
    if not hasattr(self, "_normal_responses_ts"):
        self._normal_responses_ts = {}
    try:
        # As of 2026-10-18: baseline is **evidence observation**, must bypass process-level deduplication.
        # 6 LFI and 5 SSRF suspiciously all come from here). Note that no_dedup enters.
        resp = await safe_request(target, self.session, method="GET", timeout=15, no_dedup=True)
        normal_resp = ((resp[0], resp[1], resp[2] if len(resp) > 2 else {})
                       if resp is not None else (0, "", {}))
    except Exception:  # noqa: BLE001
        normal_resp = (0, "", {})
    if _baseline_unusable(normal_resp):
        logger.warning(
            f"   ⚠️ 基线不可用（status={normal_resp[0]}, len={len(str(normal_resp[1] or ''))}）: {target}"
            f" —— 不落缓存（后续任务会重试），该轮 diff 类判据按无基线处理"
        )
        _unusable_map = getattr(self, "_normal_responses_unusable", None)
        if isinstance(_unusable_map, dict):
            _unusable_map[target] = time.time()
        return normal_resp
    async with self._normal_responses_lock:
        if force or target not in self._normal_responses:
            if len(self._normal_responses) >= self._max_normal_responses:
                oldest_key = next(iter(self._normal_responses))
                del self._normal_responses[oldest_key]
                self._normal_responses_ts.pop(oldest_key, None)
                _evicted_unusable = getattr(self, "_normal_responses_unusable", None)
                if isinstance(_evicted_unusable, dict):
                    _evicted_unusable.pop(oldest_key, None)
            self._cache_normal_response(target, normal_resp)
    return normal_resp


def _dbms_from_tech(tech_stack) -> str:
    """从 recon 技术栈推断数据库类型，供 sqlmap `--dbms` 使用（2026-09-17）。

    价值：实测项目**从不把指纹传给 sqlmap** → sqlmap 只能对所有方言盲试。
    限定 DBMS 后既减少请求数（收敛尝试范围），也让 payload 更贴合目标方言。
    只返回 sqlmap 认可的方言名；识别不出（或非 SQL 类如 mongo）返回空串（不传参）。
    """
    _MAP = (
        ("mariadb", "mysql"), ("percona", "mysql"), ("mysql", "mysql"),
        ("postgres", "postgresql"), ("pgsql", "postgresql"),
        ("oracle", "oracle"), ("sql server", "mssql"), ("mssql", "mssql"),
        ("sqlite", "sqlite"),
    )
    low = " ".join(str(t).lower() for t in (tech_stack or []))
    for kw, name in _MAP:
        if kw in low:
            return name
    return ""


async def _maybe_sqlmap_confirm(result: Dict, target: str, param: str, dbms: str = "") -> None:
    """对 SQLi 类检出调用 sqlmap 做轻量确认（不提取数据），成功则 enrich finding。

    失败/未实锤均不影响原引擎检测结果（优雅降级）。
    ``dbms``：由 recon 技术栈推断的数据库类型（可空）。传了它就少走方言盲试。
    """
    rtype = str(result.get("type", ""))
    if "SQL" not in rtype.upper() and "注入" not in rtype and "sql" not in rtype.lower():
        return
    if not settings.sqli_sqlmap_confirm:
        return
    if get_tool_path("sqlmap") is None:
        return
    try:
        wrapper = SQLMapWrapper(target, session=None, timeout=120, level=2, risk=1)
        conf = await wrapper.confirm(target, param, method="GET")
        if conf.get("confirmed"):
            result["sqlmap_confirmed"] = True
            result["confidence"] = "high"
            result["evidence"] = (str(result.get("evidence", "")) + " | [sqlmap 已确认注入点]")[:500]
            try:
                result["poc"] = wrapper.generate_poc(result)
            except Exception:  # noqa: BLE001
                audit_suppressed()
            if settings.sqli_sqlmap_extract:
                try:
                    ext = await wrapper.extract(target, param, method="GET", dbms=dbms)
                    if ext.get("extracted"):
                        result["sqlmap_extracted"] = {
                            key: value
                            for key, value in ext.items()
                            if key not in ("raw_tail", "extracted") and value
                        }
                        result["exploit_verified"] = True
                        # Round120：数据提取成功=复现实锤，激活 _REPRO_SIGNAL_KEYS 幽灵键。
                        result["exploit_reproduced"] = True
                        result["evidence"] = (
                            f"{str(result.get('evidence', ''))} | "
                            f"[sqlmap 实锤并提取: {result['sqlmap_extracted']}]"
                        )[:800]
                        logger.info(f"   💉 [SQLMap] 数据提取成功: {result['sqlmap_extracted']}")
                except Exception as _extend_err:  # noqa: BLE001
                    logger.debug(f"   💉 [SQLMap] 数据提取异常（忽略）: {_extend_err}")
            logger.info(f"   💉 [SQLMap] 确认 SQLi: {target} param={param}")
        else:
            logger.debug(f"   💉 [SQLMap] 轻量确认未实锤（保留原引擎判定）: {param}")
    except Exception as _e:  # noqa: BLE001
        logger.debug(f"   💉 [SQLMap] 确认异常（忽略）: {_e}")


def _mark_echo_technical_proof(finding: Dict) -> bool:
    """注入串原样出现在**自己的证据**里 ⇒ 技术确认（不依赖 LLM 背书）。

    2026-11-18 实测（demo.testfire.net 第 2 轮，form action 并入端点池之后）：
      引擎在 `search.jsp?query` 上抓到了真回显 —— evidence 原文
      `[context=body] y:<br /><br /> <scriPT>aLErT(1)</SCRipt>`；
      但同一时段 LLM 侧降级，StreamVerify 重验达上限后把这批 finding **放弃**
      ⇒ 终稿收敛只能把它塞进 pending_review，真漏洞变成「待复核」。

    回显是**可复算的技术观测**：同一发同一收，重放即同结论，不需要模型。故标
    `technical_confirmed`（已在 `_hard_proof` 白名单里）⇒ 终稿保留严重度。
    只在 XSS 类 finding 上做（其它类型的"回显"不代表可利用）。
    """
    if not isinstance(finding, dict):
        return False
    _ty = str(finding.get("type") or "").lower()
    if "xss" not in _ty and "跨站" not in _ty:
        return False
    _pl = str(finding.get("payload") or "").strip()
    if not _pl:
        return False
    _blob = " ".join(str(finding.get(k) or "") for k in ("evidence", "response_snippet"))
    _norm = lambda s: " ".join(str(s or "").split()).lower()  # noqa: E731
    if _norm(_pl) not in _norm(_blob):
        return False
    finding["technical_confirmed"] = True
    finding["technical_proof"] = f"payload echoed verbatim: {_pl[:80]}"
    # 明写留痕：后续若被降级，日志能直接回答"为什么它还保持 High"。
    logger.info(
        "   🔒 技术确认（payload 原样回显）: %s @ %s (param: %s)",
        str(finding.get("type") or ""), str(finding.get("url") or ""),
        str(finding.get("parameter") or ""))
    return True


async def _execute_engine_check(self, task: Dict) -> Optional[Dict]:
    try:
        task.pop("_breaker_requeued", None)  # R17c：每次进入该检查先清旧标记
    except Exception:  # noqa: BLE001 - 标记清理失败不影响执行
        pass
    engine_name = task.get("engine")
    target = task.get("target", self.target)
    if task.get("signed_url"):
        target = task["signed_url"]
    param = task.get("param")
    payload_limit = task.get("payload_limit", 5)
    if not engine_name or not param:
        return None
    self._processed_params.add(param)
    if int(settings.sticky_fail_threshold) > 0:
        if not hasattr(self, "_sticky_blacklist"):
            self._sticky_blacklist = set()
        _skey = (engine_name, target, str(param or ""))
        if _skey in self._sticky_blacklist:
            logger.info(f"   ⏭️ [D1] 粘滞剔除命中，跳过: {engine_name}/{param}")
            return None
    if settings.engine_early_stop_on_confirmed and (target, param) in self._confirmed_params:
        _confirmed_cats = self._confirmed_categories.get((target, param), set())
        _eng_cat = vuln_category(engine_name)
        # Otherwise, if any High/Critical parameter is confirmed, all orthogonal special items are caught.
        if _eng_cat == 'misc':
            _eng_cat = None
        if _eng_cat and _eng_cat in _confirmed_cats:
            logger.info(f"   ⏭️ [早停] 同参数已确认同类漏洞({_eng_cat})，跳过 {engine_name} on {param}")
            return None
    if settings.incremental_scan or getattr(self, "_resume_skip_done", False):
        _inc_key = (engine_name, target, param)
        if _inc_key in self._incremental_scanned:
            logger.info(f"   ⏭️ [增量] 已扫过: {engine_name} {param}")
            return None
    engine = get_engine_by_name(engine_name)
    if not engine:
        logger.debug(f"   ⚠️ 未知引擎: {engine_name}")
        return None
    _ledger = None
    try:
        from vulnclaw.core.coverage import get_coverage_ledger
        _ledger = get_coverage_ledger(target=str(target))
    except Exception:  # noqa: BLE001
        _ledger = None
    # Note: The key must maintain the complete URL (including query), not normalized by path, to avoid false positives due to baseline semantic changes.
    _ttl = float(settings.normal_baseline_ttl_s or 300)
    _need_refresh = False
    inflight = None
    async with self._normal_responses_lock:
        normal_resp = self._normal_responses.get(target)
        _ts = float(getattr(self, "_normal_responses_ts", {}).get(target) or 0.0)
        _stale = bool(normal_resp is not None and (time.time() - _ts) > _ttl)
        _bad = bool(normal_resp is not None and _baseline_unusable(normal_resp))
        # 2026-10-20 (D2 Negative Cache): The bad baseline originally 'only warned, did not leave anything' ⇒ The same 404 target was hit by each
        _unusable_ttl = float(settings.normal_baseline_unusable_ttl_s or 120)
        _u_ts = float(getattr(self, "_normal_responses_unusable", {}).get(target) or 0.0)
        _u_fresh = bool(normal_resp is None and (time.time() - _u_ts) < _unusable_ttl)
        _need_refresh = (normal_resp is None or _stale or _bad) and not _u_fresh
        if _need_refresh:
            inflight = self._normal_resp_inflight.get(target)
            if inflight is None:
                if _stale or _bad:
                    logger.info(
                        f"   ♻️ 基线{'过期' if _stale else '不可用'}（age={time.time() - _ts:.0f}s, "
                        f"ttl={_ttl:.0f}s）→ 重新拉取: {target}"
                    )
                inflight = asyncio.ensure_future(
                    _fetch_normal_response(self, target, force=normal_resp is not None))
                self._normal_resp_inflight[target] = inflight
    if _need_refresh and inflight is not None:
        try:
            normal_resp = await asyncio.shield(inflight)
        except Exception:  # noqa: BLE001
            normal_resp = (0, "", {})
        finally:
            async with self._normal_responses_lock:
                self._normal_resp_inflight.pop(target, None)
    if normal_resp is None:
        normal_resp = (0, "", {})
    if _baseline_unusable(normal_resp):
        logger.debug(
            f"   ⚠️ 本轮无可用基线（target={target}）→ diff 类判据自动失效，不产出疑似"
        )
    # 2026-09-19 Contract Normalization (Deep Defense): `_normal_responses` historically had a dict write form
    # (coverage.json tested this round 12/48 engine failures, over a dozen engines got empty baseline. Write a fallback for one.).
    if isinstance(normal_resp, dict):
        normal_resp = (
            normal_resp.get("status", 0),
            normal_resp.get("text", "") or "",
            normal_resp.get("headers", {}) or {},
        )
    # However, it will be recorded as ran/0 —— which reads as 'checked, no vulnerabilities'. Change to skipped + reason (retryable),
    _starve = _evidence_starve_reason(target, normal_resp)
    if _starve:
        # R17c：熔断是**可恢复的瞬时饥饿** —— 不消费任务，挂回队列 + 有界重试（最多 3 次）。
        # 旧行为在熔断期把任务直接记 skipped（natas13 实测 6,364 条 skipped(breaker)），
        # 冷却结束后本可跑到的引擎必须重新获得机会。
        if (_starve == _STARVE_BREAKER
                and not task.get("_no_breaker_requeue")
                and int(task.get("_breaker_retries") or 0) < 3):
            _bq = getattr(self, "task_queue", None)
            _b_retry = getattr(_bq, "retry_task", None) if _bq is not None else None
            _b_tid = task.get("task_id")
            _b_hard_closed = int(getattr(_bq, "_admission_min_priority", 0) or 0) >= 99
            _b_state = task.get("_breaker_requeue_state")
            _b_claimed = False
            if isinstance(_b_state, dict):
                if _b_state.get("done"):
                    # 同 bundle 的兄弟引擎已认领本次挂起（正在等冷却 / 已重入队）⇒ 本子任务直接退场
                    return None
                _b_state["done"] = True
                _b_claimed = True
            _b_ok = False
            if _b_tid and callable(_b_retry) and not _b_hard_closed:
                try:
                    from vulnclaw.core.utils import http_breaker_remaining as _hbr
                    _b_remain = float(_hbr(str(target)) or 0.0)
                except Exception:  # noqa: BLE001
                    _b_remain = 0.0
                # 先等冷却（有界 10s）再重入队：等待期间任务不占堆条目，别的 worker 不会提前抢到它重复烧额度
                await asyncio.sleep(min(max(_b_remain, 0.0), 10.0))
                try:
                    _b_ok = bool(await _b_retry(str(_b_tid), reason="http_breaker"))
                except Exception:  # noqa: BLE001 - 重试失败退回原 skipped 口径
                    _b_ok = False
            if _b_ok:
                if isinstance(_b_state, dict):
                    _b_state["ok"] = True
                task["_breaker_requeued"] = True
                task["_breaker_retries"] = int(task.get("_breaker_retries") or 0) + 1
                logger.info(
                    f"   ⏳ [熔断挂起] {engine_name} @ {target} → 任务回队列"
                    f"（第 {task['_breaker_retries']}/3 次，剩余冷却 {_b_remain:.0f}s）")
                return None
            if _b_claimed and isinstance(_b_state, dict):
                _b_state["done"] = False
        self._starved_engine_skips = int(getattr(self, "_starved_engine_skips", 0) or 0) + 1
        _logged = getattr(self, "_starved_logged", None)
        if _logged is None:
            _logged = set()
            self._starved_logged = _logged
        _key = (str(target).split("//")[-1].split("/")[0].lower(), _starve)
        if _key not in _logged:
            _logged.add(_key)
            logger.warning(
                f"   🚫 [证据饥饿] {engine_name} 跳过 {target}：{_starve}"
                "（该目标本轮请求被控制平面拦下 ⇒ 未观测到服务端字节，不等于无漏洞；"
                "已记 coverage=skipped 供下轮重试）"
            )
        if _ledger is not None:
            try:
                _ledger.record_skipped(str(target), engine_name, _starve)
            except Exception:  # noqa: BLE001
                pass
        _mark_be = getattr(self, "_mark_budget_exhausted", None)
        if _mark_be is not None:
            try:
                _mark_be(_starve)
            except Exception:  # # noqa: BLE001 - The closing flag must not affect the scan
                pass
        return None
    parsed_query = target.split('?')[1] if '?' in target else ''
    current_model = await self._get_next_model()
    provider_key = self._model_to_provider.get(current_model)
    _t0 = time.monotonic()
    # (default 90s) asyncio.wait_for(_run_one), timeout returns None ⇒ This engine's round
    # **All confirmed findings are discarded**, and coverage is not written. This section previously hardcoded timeout=120,
    _base_budget = float(settings.engine_task_timeout_s or 90)
    _engine_budget = _base_budget
    _bundle_outer = task.get("_bundle_outer_timeout_s")
    if _bundle_outer is not None:
        _engine_budget = engine_inner_budget_s(
            engine_name, base_s=_base_budget, outer_s=_bundle_outer)
    # Remaining time in the bundle (including lock waiting): The engine budget must not exceed it, otherwise the engine fallback
    _inner_abs = task.get("_bundle_inner_deadline_ts")
    if _inner_abs is not None:
        try:
            _remaining = float(_inner_abs) - time.monotonic()
        except (TypeError, ValueError):
            _remaining = None
        if _remaining is not None:
            _cap = max(1.0, _remaining - _ENGINE_FALLBACK_GRACE_S)
            _engine_budget = max(1.0, min(_engine_budget, _cap))
    # 2026-10-21 Fix (R19 tested bundle sub-timeout 9 times ⇒ All confirmed findings lost):
    # The inner engine deadline must be significantly less than the outer wait_for, otherwise the outer timeout cancels the coroutine first.
    _kill_margin = max(4.0, min(20.0, _engine_budget * 0.15))
    _engine_timeout_cap = max(1.0, max(1.0, _engine_budget - _kill_margin)) + _ENGINE_FALLBACK_GRACE_S
    # Shared singleton engine: `max_payloads` is rewritten by this call ⇒ Must restore the original value in finally, otherwise the same
    # engine, when scheduled concurrently with multiple parameters/multiple targets, will interfere with payload limits (concurrent modification risk).
    _orig_max_payloads = None
    try:
        if hasattr(engine, 'max_payloads'):
            _orig_max_payloads = engine.max_payloads
            engine.max_payloads = payload_limit
        kwargs = {"deadline": time.monotonic() + max(1.0, _engine_budget - _kill_margin)}
        if engine_name in ("cmdi", "ssrf") and self._collaborator_domain:
            kwargs["interactsh_domain"] = self._collaborator_domain
        if engine_name in ("state_chain", "stored_tracker"):
            kwargs["endpoints"] = _global_scan_endpoints(self)
        if settings.incremental_scan or getattr(self, "_resume_skip_done", False):
            self._incremental_scanned.add((engine_name, target, param))
            # This path is wrapped with `asyncio.wait_for(..., timeout=120)` ⇒ **Timeout is an inevitable scenario**,
            # not an exception scenario ⇒ When TimeoutError is raised, the task is **already marked as completed** ⇒ Never retry.
            # ⇒ Only keep this round's deduplication (`_incremental_scanned`), and mark as completed after await success.
            _cp2 = getattr(self, "_checkpoint", None)
        else:
            _cp2 = None
        # ===== sqlmap 工具优先：参数级三态消费（只对 sqli 引擎）=====
        # nacos_exposure 的同类三态消费（2026-11-22 bundle 缺口修复）在下方紧邻 engine.check 处。
        # None=没跑过 → 原样走引擎；[]=跑过且该参数干净 → 记账后跳过；[..]=命中 → 落库后返回。
        # 三条都不可交换：把 None 当 [] 就是"买不到结论当成没漏洞"（静默漏报）。
        if str(engine_name or "").strip().lower() == "sqli":
            _sv_rows = None
            try:
                from vulnclaw.core.sqli_tool_first import sqlmap_finding, sqlmap_verdict
                _sv_rows = sqlmap_verdict(target, param)
            except Exception as _sv_exc:  # noqa: BLE001 - 索引不可用一律按未知，回落引擎
                _sv_rows = None
                logger.debug(f"   💉 [sqlmap] 三态查询失败（回落引擎）: {_sv_exc}")
            if _sv_rows is not None:
                _sv_elapsed = round(time.monotonic() - _t0, 3)
                if _sv_rows:
                    _sv_find = None
                    for _row in _sv_rows:
                        try:
                            _sv_find = sqlmap_finding(_row, target, param)
                        except Exception as _sf_exc:  # noqa: BLE001 - 单行组装失败不否定整批
                            logger.debug(f"   💉 [sqlmap] finding 组装失败（跳该行）: {_sf_exc}")
                            continue
                        if _sv_find:
                            break
                    if _sv_find is not None:
                        _sv_find.setdefault("engine", engine_name)
                        _sv_find["url"] = target
                        _sv_find["parameter"] = param     # 历史坑：工具条目的 parameter 曾被写成 URL
                        self._total_engine_calls += 1
                        self._record_engine_metric(engine_name, _sv_elapsed, hit=True)
                        _add_ok = False
                        try:
                            self._add_finding(_sv_find, "sqlmap")
                            _add_ok = True
                        except Exception as _af_exc:  # noqa: BLE001 - 落库失败 ⇒ 回落引擎重查，绝不丢结论
                            logger.warning(f"   💉 [sqlmap] 命中落库失败，回落引擎: {_af_exc}")
                        if _add_ok:
                            try:
                                _ledger.record_run(str(target), engine_name, findings=1,
                                                   duration=_sv_elapsed)
                            except Exception:  # noqa: BLE001 - 记账失败不影响结论
                                audit_suppressed()

                            logger.info(f"   💉 [sqlmap][tool-first] 命中并落库: {param} @ {target}")
                            return _sv_find
                else:
                    self._total_engine_calls += 1
                    self._record_engine_metric(engine_name, _sv_elapsed, hit=False)
                    try:
                        _ledger.record_skipped(str(target), engine_name, "sqlmap_tool_clean")
                    except Exception:  # noqa: BLE001 - 记账失败不影响跳过决定
                        audit_suppressed()

                    logger.info(f"   💉 [sqlmap][tool-first] 工具已跑且该参数干净，跳过引擎: {param} @ {target}")
                    return None
        # ===== nacos_exposure 工具优先：bundle 引擎判定收敛（2026-11-22 缺口修复）=====
        # 引擎的接入点长在 scan()（NacosExposureEngine._tool_first），而 bundle 走
        # engine.check 恰好绕过它 ⇒ 工具命中结论在此不可见。查 tool_hit_index 三态
        # （与 sqli/sqlmap 的 sqlmap_verdict 三态同形、与 NacosExposureEngine.scan 的
        # _tool_first 同口径）：
        #   None=工具没跑过 ⇒ 原样走引擎（自研兜底，现状不变）；
        #   [..]=命中 ⇒ 交出 tool_finding（工具背书字段），不再让引擎自研重判；
        #   []=跑过且该通道干净 ⇒ 与 scan 侧"闭嘴"口径一致（原样走引擎会二猜出重复报/误报）。
        _bt = _BUNDLE_TOOL_SLICES.get(str(engine_name or "").strip().lower())
        if _bundle_outer is not None and _bt:
            from vulnclaw.core import tool_judges as _tj

            _nt = _bt
            _nt_rows = _tj.exposure_findings(
                target,
                tool=_nt["tool"],
                template_any=_nt.get("template_any", ()),
                template_substrings=_nt.get("template_substrings", ()),
                require_slices=_nt["require_slices"],
                type_prefix="Nuclei",
            )
            if _nt_rows is not None:
                _nt_elapsed = round(time.monotonic() - _t0, 3)
                if _nt_rows:
                    _nt_find = _nt_rows[0]
                    _nt_find.setdefault("engine", engine_name)
                    _nt_find["url"] = target
                    _nt_find["parameter"] = param
                    self._total_engine_calls += 1
                    self._record_engine_metric(engine_name, _nt_elapsed, hit=True)
                    try:
                        self._add_finding(_nt_find, "nuclei")
                        if _ledger is not None:
                            try:
                                _ledger.record_run(str(target), engine_name, findings=1,
                                                   duration=_nt_elapsed)
                            except Exception:  # noqa: BLE001 - 记账失败不影响结论
                                audit_suppressed()
                        logger.info(
                            f"   🧭 [nacos][tool-first] 工具命中并落库（bundle 引擎收敛）: {param} @ {target}"
                        )
                        return _nt_find
                    except Exception as _nf_exc:  # noqa: BLE001 - 落库失败 ⇒ 回落引擎重查，绝不丢结论
                        logger.warning(f"   🧭 [nacos][tool-first] 命中落库失败，回落引擎: {_nf_exc}")
                else:
                    self._total_engine_calls += 1
                    self._record_engine_metric(engine_name, _nt_elapsed, hit=False)
                    try:
                        _ledger.record_skipped(str(target), engine_name, "tool_ran_clean")
                    except Exception:  # noqa: BLE001 - 记账失败不影响跳过决定
                        audit_suppressed()
                    logger.info(
                        f"   🧭 [nacos][tool-first] 工具已跑且该通道干净，跳过引擎（与 scan 侧闭嘴口径一致）: {param} @ {target}"
                    )
                    return None
        result = await asyncio.wait_for(
            engine.check(
                url=target,
                param=param,
                normal_resp=normal_resp,
                parsed_query=parsed_query,
                session=self.session,
                **kwargs
            ),
            # Do not write a second number here: the two must be identical, otherwise the engine fallback will break through the inner wait_for
            # —— The performance is identical to the "inner never reachable" incident recorded by _BUNDLE_OUTER_MARGIN_S).
            timeout=max(1.0, kwargs["deadline"] - time.monotonic()) + _ENGINE_FALLBACK_GRACE_S
        )
        # The engine is marked as completed only after a successful return (timeout/exception goes below except, do not write checkpoint ⇒ retryable in the next round).
        if _cp2 is not None:
            try:
                _cp2.mark_task_done(engine_name, target, param)
            except Exception:  # noqa: BLE001 - Marking failure must not affect the scan
                audit_suppressed()
        self._total_engine_calls += 1
        self._record_engine_metric(engine_name, time.monotonic() - _t0, hit=bool(result))
        if _ledger is not None:
            try:
                _ledger.record_run(str(target), engine_name,
                                   findings=1 if result else 0,
                                   duration=round(time.monotonic() - _t0, 3))
            except Exception:  # noqa: BLE001
                pass
        if result:
            result.setdefault("engine", engine_name)
            try:
                from vulnclaw.growth.bridges import suppress_findings
                _snap = dict(result)
                _snap.setdefault("parameter", param)
                _kept, _suppressed = suppress_findings(_snap)
                if _suppressed:
                    logger.info(f"   ⏭️ [Growth] 账本抑制强误报: {result.get('type', engine_name)} on {param}")
                    if _kept is None:
                        await self.rate_limiter.record_success(current_model)
                        if provider_key:
                            await self.balancer.record_result(provider_key, success=True)
                        return None
            except Exception:  # noqa: BLE001
                pass
            # Critical: Confirm that failure/exception does not affect the engine's original detection, to avoid losing findings
            try:
                _dbms = _dbms_from_tech(
                    (getattr(self, "_recon_brief", {}) or {}).get("tech_stack", [])
                )
                await _maybe_sqlmap_confirm(result, target, param, dbms=_dbms)
            except Exception as _ce:  # noqa: BLE001
                logger.debug("   [SQLMap] 确认异常（忽略，保留引擎判定）: %s", _ce)
            try:
                result = annotate_chain_info(result, target, param)
            except Exception:  # noqa: BLE001
                audit_suppressed()
            if 'role' in kwargs and 'response' in kwargs:
                await self.context.store_role_response(
                    kwargs.get('role', 'default'),
                    target,
                    kwargs.get('response', '')
                )
            # 2026-11-18：把引擎手上的 payload 一并交下去 —— local_filter 只有在
            # 「我们注入的串原样出现在响应里」时才允许声明 reflected_input，
            # 否则硬证据规则拿不到 kinds（xss.echo_payload.v1 判空 ⇒ 真反射被降级）。
            direct_finding = self.local_filter.quick_rule_check(
                param, result.get("evidence", ""), target,
                payload=str(result.get("payload") or ""))
            if direct_finding:
                _mark_echo_technical_proof(direct_finding)
                direct_finding['parameter'] = param
                direct_finding['url'] = target
                direct_finding['source'] = 'local_filter'
                self._pending_verify.append(direct_finding)
                self._funnel_bump("queued_for_verify")
                try:
                    await self._stream_notify_pending(1)
                except Exception as _se:  # noqa: BLE001
                    logger.debug("   [StreamVerify] notify direct_finding 失败（不影响 finding）: %s", _se)
                logger.info(f"   Rule finding queued for verification: {direct_finding.get('type')} (param: {param})")
                result["parameter"] = param
                self._pending_verify.append(result)
                self._funnel_bump("queued_for_verify")
                try:
                    await self._stream_notify_pending(1)
                except Exception as _se:  # noqa: BLE001
                    logger.debug("   [StreamVerify] notify engine result 失败（不影响 finding）: %s", _se)
                await self.rate_limiter.record_success(current_model)
                if provider_key:
                    await self.balancer.record_result(provider_key, success=True)
                return result
            result["parameter"] = param
            _mark_echo_technical_proof(result)
            self._pending_verify.append(result)
            self._funnel_bump("queued_for_verify")
            try:
                await self._stream_notify_pending(1)
            except Exception as _se:  # noqa: BLE001
                logger.debug("   [StreamVerify] notify finding 失败（不影响 finding）: %s", _se)
            logger.info(f"   Finding queued for verification: {result.get('type')} (param: {param})")
            await self.rate_limiter.record_success(current_model)
            if provider_key:
                await self.balancer.record_result(provider_key, success=True)
            return result
        await self.rate_limiter.record_success(current_model)
        if provider_key:
            await self.balancer.record_result(provider_key, success=True)
        return None
    except asyncio.TimeoutError:
        # Pure-engine mode has no model: recording a failure against "" pollutes the
        # limiter with fake "模型  超时" cooldowns (live 2026-11-17: 54 such lines in one
        # run, all of them engine-check timeouts, none an LLM call).
        if current_model:
            await self.rate_limiter.record_failure(current_model, 408, "Timeout")
        if provider_key:
            await self.balancer.record_result(provider_key, success=False, status_code=408)
        # Timeout is one of the main sources of 'engine hit lost'.
        # As of 2026-10-20: The inner hard-coded 120 has been changed to 'engine budget + 5s floor', reporting based on actual budget.
        self._funnel_bump("dropped", 1, "engine_timeout")
        logger.warning(f"   ⏭️ 引擎检查超时({_engine_timeout_cap:.0f}s): {engine_name} {param}")
        # Unified ledger: Timeout = **not fully tested**, not 'no problem'. AI can rerun this engine+parameters based on this.
        self._pending_review_add(
            kind="gap", reason="engine_timeout",
            extra={"engine": engine_name, "param": param, "target": str(target),
                   "timeout_s": round(_engine_timeout_cap, 1)})
        self._record_engine_metric(engine_name, time.monotonic() - _t0, hit=False, timeout=True)
        if _ledger is not None:
            try:
                _ledger.record_failed(str(target), engine_name, "timeout")
            except Exception:  # noqa: BLE001
                pass
        # As of 2026-10-24 ledger: Single engine timeout previously only left warnings/metrics, ledger has no record of this (swallowed 'not fully tested').
        ledger_emit("skipped", task_id=_tid(task), engine=engine_name,
                    target=str(target), param=param, source="phases_executor",
                    detail={"reason": "engine_timeout", "kind": "engine_check",
                            "budget_s": round(_engine_timeout_cap, 1)})
        return None
    except Exception as e:  # noqa: BLE001
        error_str = str(e)
        # As of 2026-09-19 attribution fix: Engine internal exceptions (TypeError/KeyError due to contract mismatch, etc.).
        # No longer pretend to be 'LLM Supplier 500' to discount model QPS/accumulate model failure counts.
        if _looks_like_provider_error(e):
            if current_model:
                await self.rate_limiter.record_failure(current_model, 500, error_str)
            await self._record_model_result(current_model, False, error_str)
            if provider_key:
                await self.balancer.record_result(provider_key, success=False, status_code=500)
            logger.warning(f"   ❌ 执行失败（归因: LLM 供应商）: {engine_name}/{param} - {e}")
        else:
            logger.warning(
                f"   🐞 引擎自身异常（归因: 引擎，不计入 LLM 失败）: "
                f"{engine_name}/{param} - {type(e).__name__}: {e}"
            )
        self._record_engine_metric(engine_name, time.monotonic() - _t0, hit=False, error=True)
        if _ledger is not None:
            try:
                _ledger.record_failed(str(target), engine_name, error_str[:200])
            except Exception:  # noqa: BLE001
                pass
        ledger_emit("failed", task_id=_tid(task), engine=engine_name,
                    target=str(target), param=param, source="phases_executor",
                    detail={"kind": "engine_check", "error": error_str[:200]})
        return None
    finally:
        # Restore the history candidate injection for engine.max_payloads (fix point for concurrent string modification risk, see comments inside try).
        if _orig_max_payloads is not None:
            try:
                engine.max_payloads = _orig_max_payloads
            except Exception:  # noqa: BLE001
                pass
__all__ = ['_cache_normal_response', '_ai_reshuffle_engines', '_run_business_logic_scan', '_execute_batch', '_run_api_version_scan', '_run_smuggling_scan', '_run_http2_ws_scan', '_run_cache_poison_scan', '_execute_with_limiting', '_run_one_task', '_execute_task', '_safe_parse_bundle_json', '_execute_engine_bundle', '_execute_artifact_scan', '_execute_global_scan', '_execute_engine_check', '_run_react_deep_dive', '_collect_react_candidates', '_react_fallback_params', '_merge_react_findings', '_run_chain_router', '_chain_ssrf_reach', '_chain_ssrf', '_chain_upload', '_chain_identity_binding', '_generate_clues_for_dive', '_persist_scan_memory', '_run_multi_agent_dive', '_resolve_agent_conflicts', '_sticky_mark_failed', '_mark_budget_exhausted', '_sweep_budget_exhausted_tasks', '_chain_redis_unauth', '_chain_cross_role']

async def _chain_redis_unauth(self, finding: Dict) -> int:
    """Redis 未授权只读判定（P1-7 补全，判据委托 chain_proof.assess_redis_unauth）。

    只读语义铁律：仅发 PING/INFO（禁 SET/DEL 等写命令）——危险红线写死在实现里。
    判据不成立/响应样本不全 ⇒ 不产出 finding（fail-safe，绝不"没测到当安全"）。
    返回：本步成立的 finding 数（0/1）。"""
    url = str(finding.get("url", "") or "")
    param = str(finding.get("parameter", "") or "")
    if not url:
        return 0
    try:
        from vulnclaw.core.chain_proof import assess_redis_unauth
    except Exception as _e:  # noqa: BLE001
        logger.debug(f"[ChainRouter] assess_redis_unauth 导入失败: {_e}")
        return 0
    # 只读探测：PING/INFO（无写命令）
    import asyncio as _aio
    _probe_resp = ""
    try:
        _reader, _writer = await _aio.wait_for(
            _aio.open_connection("127.0.0.1", 6379), timeout=5.0)
        _writer.write(b"PING\r\nINFO\r\n")
        await _writer.drain()
        _data = await _aio.wait_for(_reader.read(4096), timeout=5.0)
        _probe_resp = (_data.decode("utf-8", "replace") or "")
        _writer.close()
    except Exception as _e:  # noqa: BLE001
        logger.debug(f"[ChainRouter] Redis 探测不可达: {_e}")
        return 0
    verdict = assess_redis_unauth(info_sample=_probe_resp, no_prior_authentication=True)
    if not verdict or not verdict.get("reportable"):
        logger.debug("[ChainRouter] redis_unauth 判据不成立（如实不报）")
        return 0
    self._add_finding({
        "url": url,
        "parameter": param,
        "type": "Redis未授权访问（链式只读判定）",
        "severity": "High",
        "confidence": "high",
        "evidence": "Redis 只读探测（PING/INFO）命中未授权判据——写命令禁用（危险红线）",
        "source": "chain_router",
        "chain_capability": "chain:redis_unauth_exec",
    })
    return 1


async def _chain_cross_role(self, finding: Dict) -> int:
    """越权候选 → 四腿判据跨身份复测（P1-7 补全，复用 idor_four_leg）。

    与 _chain_identity_binding 同判据源（idor_four_leg），差异在触发链与产物：
    本执行器面向 cross_role 链产物（verified:cross_role）。四腿不齐 ⇒ 不产出。"""
    from vulnclaw.core.idor_four_leg import evaluate_four_legs
    url = str(finding.get("url", "") or "")
    param = str(finding.get("parameter", "") or "")
    legs_raw = finding.get("idor_legs")
    if not isinstance(legs_raw, (list, tuple)) or not legs_raw or not url or not param:
        return 0
    try:
        verdict = evaluate_four_legs(legs_raw)
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"[ChainRouter] cross_role 判据异常（记未证）: {exc}")
        return 0
    if not bool(getattr(verdict, "reportable", False)):
        return 0
    self._add_finding({
        "url": url,
        "parameter": param,
        "type": "越权访问（跨角色四腿复测）",
        "severity": "High",
        "confidence": "high",
        "evidence": str(finding.get("evidence") or "")[:500],
        "source": "chain_router",
        "chain_capability": "chain:cross_role_exec",
    })
    return 1
