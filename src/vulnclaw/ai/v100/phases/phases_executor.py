# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Implementation functions for the v100 executor phase."""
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
)
from vulnclaw.engines.input_engines import BusinessLogicEngine
from vulnclaw.engines.auxiliary_engines import APIVersionDiffEngine, RequestSmugglingEngine, HTTP2WebSocketEngine
from vulnclaw.engines.http_engines import CachePoisonEngine
from vulnclaw.engines.base import annotate_chain_info, BaseEngine, is_transport_sentinel
from vulnclaw.deepsec.sqlmap_wrapper import SQLMapWrapper
from vulnclaw.ai.v100.smart_queue import is_protected_task
from vulnclaw.core.http_client import url_in_scope, parse_scope

# 2026-10-24 阶段1建账本：执行边界打点。唯一入口 ledger_emit（emit 永不 raise，
# 账本故障不影响扫描主流程），事件落盘 _runtime_cache/ledger/task_events.jsonl。
from vulnclaw.core.task_ledger import ledger_emit


def _tid(task: Any):
    """从任务 dict 提取 task_id；缺失时显式返回 None（账本记 NO_TASK_ID，不编造 id）。"""
    try:
        return task.get("task_id") or None
    except Exception:  # noqa: BLE001 - 取 id 失败不得影响执行主流程
        return None


# ============================================================
# 提前 return 的语义纠正：**未执行** ≠ finished/failed
# ============================================================
# 2026-10-24 阶段2 账本（R33 对账暴露）：_run_one_task 有多处提前 return（D2 越界剔除 /
# AI 引擎黑名单 / SP27 指令排除 / deadline 耗尽 / 预算清扫 / 未知任务类型）——它们
# **都进不了 _lifecycle**，因此账本里没有 started。但原实现只调
# complete_task(task_id, success=...)，而 complete_task 会打 finished/failed。
# 语义上"已执行完"与"根本没执行"是两回事：前者计入 I3（started == finished+failed）
# 的右端，后者应计入 skipped（I1/I2 的去向）。
#
# 处理口径（任务书要求，**不改对账器、不改 smart_queue**）：
#   · 先打 skipped（detail.reason 给出枚举化原因）；
#   · **保留** complete_task（双事件）；
#   · skipped 的 detail 里标 also_completed=True，把"这条 skipped 与紧随的
#     finished/failed 是同一任务的同一件事"这一事实写进账本，供父代理/对账器
#     决定是否改口径（去重右端），而不是靠猜。
_SKIP_REASONS = frozenset({
    "d2_out_of_scope",       # D2：目标域越界，发包前剔除（engine_target_scope_enforce）
    "ai_engine_blacklist",   # P6-4：AI 判定为无效引擎，动态黑名单
    "sp27_excluded",         # SP27：--instruction 的 Out of scope 命中
    "deadline_exhausted",    # attack 阶段墙钟预算耗尽（含预算清扫）
    "unknown_task_type",     # _execute_task 分派到不认识的 type
    # 2026-10-25 P0-2：任务被外部取消（阶段 timebox / Ctrl+C / 上层 cancel）。
    # 此前取消**只进 logger.debug**，账本里查不到 ⇒ 属于 CT-4「失败被降级为『空』」
    # 的又一形态：被取消的任务在账本里是隐形的。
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
    except Exception:  # noqa: BLE001 - 打点故障不得影响扫描
        audit_suppressed()

# ============================================================
# 异常归因：引擎自身 bug 不得记到 LLM 供应商头上
# ============================================================
# 见 docs/records/incidents/2026-09-19-exception-attribution-provider.md —— 兜底 except 曾无条件记供应商失败 ⇒ 引擎自身 TypeError/KeyError 全被当成供应商 500（实测 12 次），QPS 被连打折、排查结论失准，且默认日志级别下不可见。故归因采**白名单**（见下方 _PROVIDER_HINT_TOKENS / _PROVIDER_STATUS_RE），其余一律不碰 LLM 侧记账。
_PROVIDER_HINT_TOKENS: Tuple[str, ...] = (
    # --- 限流 / 配额 ---
    "rate limit", "ratelimit", "rate_limit", "too many requests", "quota",
    # --- LLM 客户端自身抛出的错误文案（见 ai/core.py）---
    "api error", "api 返回错误", "所有模型调用均失败", "没有可用的模型",
    "模型返回空", "返回空 choices", "内容审核", "content_filter",
    "api key", "apikey", "invalid api key",
    # --- 网关/连接层 ---
    "server disconnected", "bad gateway", "service unavailable",
    "gateway timeout", "connection reset", "connection aborted",
    # --- 供应商主机/接口名（出现在异常消息里即基本可判定为 LLM 调用）---
    "zhipu", "bigmodel", "dashscope", "aliyuncs", "deepseek", "siliconflow",
    "moonshot", "volces", "openai", "anthropic", "chat/completions",
)

# HTTP 状态码必须**与 HTTP/API 语境词同现**才算供应商错误，
# 避免 "payload 500 bytes" 这类引擎异常被误判（错误方向的误判同样有害：
# 会把目标侧网络问题算成供应商故障并压低 QPS）。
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
    # ① 超时视为供应商/网络侧（与既有 `except asyncio.TimeoutError` 分支口径一致）
    if isinstance(exc, asyncio.TimeoutError):
        return True
    # ② HTTP 状态码 + 语境词。**只用 str(exc) 做匹配**：类名（如 RuntimeError）
    #    自带 "error" 会假冒语境词，把 "payload 500 bytes" 这类引擎异常误判。
    try:
        msg = str(exc)
    except Exception:  # noqa: BLE001 - str() 都炸的异常对象按"无法归因"处理
        msg = ""
    if _PROVIDER_STATUS_RE.search(msg):
        return True
    # ③ 文案白名单（大小写不敏感）；此处带上类名（`RateLimitError` 之类本身即信号）
    text = f"{type(exc).__name__}: {msg}"
    low = text.lower()
    if any(_tok in low for _tok in _PROVIDER_HINT_TOKENS):
        return True
    # ④ 异常对象自带的状态码属性（部分 HTTP 库会带）
    for _attr in ("status", "status_code", "code"):
        try:
            _val = getattr(exc, _attr, None)
        except Exception:  # noqa: BLE001 - 属性描述符可能抛异常
            _val = None
        if isinstance(_val, int) and _val in (408, 429, 500, 502, 503, 504):
            return True
    # ⑤ 引擎自身 bug 的典型类型：显式判否（保证归因可审计，不靠"兜底默认"）
    if isinstance(exc, (AttributeError, TypeError, KeyError, IndexError, NameError,
                        UnboundLocalError, ZeroDivisionError, NotImplementedError,
                        ImportError, RecursionError, StopIteration)):
        return False
    # ⑥ 其余未识别异常：不归因到 LLM（宁可漏记，不可把引擎 bug 记成供应商故障）
    return False

# ============================================================
# D 方案: 引擎目标域硬约束 + 粘滞剔除簿记（2026-09-08）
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
    except Exception:  # noqa: BLE001
        return
    # 收集本阶段命中统计（引擎名 → finding 数）
    findings_by_engine: Dict[str, int] = {}
    for f in list(getattr(self, "findings", []) or []):
        eng = f.get("engine") or f.get("type") or ""
        if eng:
            findings_by_engine[eng] = findings_by_engine.get(eng, 0) + 1
    waf_blocks = getattr(self, "_waf_blocks", 0)
    # T12: 收口到注册表（reshuffle.engines / .system），逐字保留、只换引用。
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
    except Exception:  # noqa: BLE001 - 增强项异常不影响扫描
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
    # 去重保序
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
    except Exception:  # noqa: BLE001
        return False
    if not host:
        return False
    for a in authorities or ():
        try:
            ap = _up(str(a))
            ah = (ap.hostname or "").lower().lstrip("*.")
        except Exception:  # noqa: BLE001
            continue
        if not ah or not (host == ah or host.endswith("." + ah)):
            continue
        # 两端口都显式给出才比对（原实现口径，避免误拒默认端口）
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
        # ① 上界：不得越出 ALLOWED_SCOPE
        entries = parse_scope()
        if entries and not url_in_scope(target, entries):
            return False, (
                f"host={host} 越出 ALLOWED_SCOPE 上界（scope={entries}）"
                "—— 不发任何请求"
            )
        # ② 授权：必须命中用户显式指定的目标（含子域、端口一致）
        if _authority_allows(target, authorities):
            return True, "显式目标/子域"
        return False, (
            f"host={host} 未获授权（不在本轮显式目标内："
            f"{[str(a) for a in authorities] or '无'}）"
            "—— ALLOWED_SCOPE 只是上界，非授权"
        )
    except Exception as _e:  # noqa: BLE001
        return False, f"域校验异常: {_e}"


#: 不计入粘滞黑名单的失败原因 —— **预算/墙钟**造成的超时是调度侧信号，
#: 不是「引擎不可用」。
#:
#: 事故形态（2026-11-09 D8 复核）：`_run_one_task` 外层 `wait_for(_lifecycle)`
#: 到点后调 `_sticky_mark_failed`，同一 (engine,target,param) 第二次超时
#: （`sticky_fail_threshold` 默认 2）就把该键写进墓碑 ⇒ 后续同键任务在
#: `_execute_engine_check` 入口被永久跳过。慢的往往是整包/bundle 排队（D6 的
#: `bundle_sem` 等锁计入同一预算），引擎自身可能一次都没超时 —— 于是"预算不足"
#: 被固化成"引擎不可用"，该参数从此不再被任何引擎检测 = 系统性漏检。
#: 超时本身已由 `complete_task(success=False)` + 账本 failed 事件留痕，不需要
#: 再用墓碑表达一次。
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
    except Exception as e:  # noqa: BLE001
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
    except Exception as e:  # noqa: BLE001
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
    except Exception as e:  # noqa: BLE001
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
    except Exception as e:  # noqa: BLE001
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
    except Exception as e:  # noqa: BLE001
        logger.warning(f"⚠️ 缓存投毒扫描失败: {e}")


async def _execute_with_limiting(self):
    # ★★★ 关键修复：兜底检查 rate_limiter ★★★
    if getattr(self, 'rate_limiter', None) is None:
        from vulnclaw.ai.v100.rate_limiter import get_rate_limiter
        self.rate_limiter = get_rate_limiter(getattr(self, 'initial_qps', 3))
        logger.warning("⚠️ [_execute_with_limiting] 自动创建 rate_limiter（兜底）")
    logger.info("⚔️ [攻击执行] 开始执行（多消费者并发模式）...")
    if settings.engine_target_scope_enforce:
        from urllib.parse import urlparse as _up_d
        _mh = str(getattr(self, "target", "") or "")
        _main_host = (_up_d(_mh).hostname or "?").lower() if _mh else "?"
        _scope_entries = parse_scope()
        # 2026-10-06 P0：把"授权集合"与"上界"都记进实例，
        # 让 `phases_report` 能写进报告（可复核，而非只在日志里）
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
    # 消费点3：引擎任务并发优先读目标请求能力探测结果（未探测/失败 → None → 原静态默认值）
    from vulnclaw.core.target_capacity_probe import get_safe_concurrency
    # 工作流10：显式扫描模式指定的并发优先（用户显式意图 > 自动探测）
    _profile_conc = int(getattr(self, "scan_concurrency", 0) or 0)
    # 工作流10：--adaptive 自适应并发（探测目标 RTT/错误率后给推荐并发；默认关闭）
    if getattr(self, "scan_adaptive", False):
        try:
            from vulnclaw.core.adaptive_concurrency import get_adaptive_concurrency
            _adaptive_rec = int(await get_adaptive_concurrency().probe(self.target) or 0)
            if _adaptive_rec > 0:
                _profile_conc = _adaptive_rec
                logger.info(f"   [adaptive] 目标探测推荐并发: {_adaptive_rec}")
        except Exception as exc:  # noqa: BLE001 - 探测失败回退原并发
            logger.debug(f"自适应并发探测失败（忽略）: {exc}")
    MAX_CONCURRENT = _profile_conc or int(get_safe_concurrency() or settings.orchestrator_max_concurrent)
    # attack 阶段预算硬顶：默认 500s，须小于外层 phase_timeout_scan_s=600（保证内层 < 外层）。
    # 超预算任务判败出队（SP21.2：动态补测任务 protected 保留宽限窗口），已产出的 finding 已进 StreamVerify 队列。
    from vulnclaw.core.target_capacity_probe import get_capacity, compute_adaptive_budget
    _worker = MAX_CONCURRENT  # 已取 get_safe_concurrency() or 静态默认值
    _cap = get_capacity()
    _avg_rt_ms = (_cap.avg_rt_ms if (_cap and _cap.probed) else 200.0)
    _pending = self.task_queue.pending_count() if hasattr(self.task_queue, "pending_count") else 0
    _outer = float((getattr(self, "_phase_budgets", {}) or {}).get(
        "scan", settings.phase_timeout_scan_s))
    attack_budget = min(compute_adaptive_budget(_pending, _worker, _avg_rt_ms), _outer - 80)
    # ============================================================
    # 2026-09-21 完整性模式：attack 预算按"全局剩余时间"放宽（真扫实证驱动，P0）
    # ------------------------------------------------------------
    # 问题：上式只按**进入 attack 那一瞬**的 pending 采样估算（211 任务 → 500s，等价于
    #   假设 ~24s/任务），但实测单任务含 WAF 绕过循环 / LLM 判定 / 90s 自适应超时，
    #   普遍 30~90s；且 live_intake / 联邦补测(sp15.3) / Burp 入池在 attack 期间**持续入队**
    #   （生成时 159 → 实际待执行 211+）。结果 12:56:28 开跑、13:04:48 预算到点硬截断，
    #   watchdog 最后一条是 `queue=150 pending=160 drained=False` ⇒ **150 个任务被原地丢弃**，
    #   这就是"一轮跑不完整"的主因（上一轮 98/145、报告里 never_ran 一堆，同一个病根）。
    # 对策：完整性模式下，上限改为「全局剩余 − 后续阶段预留(verify/extras/coordinator/report
    #   各 900s 地板 → 留 3600s)」。**零额外耗时**：attack 的 worker 循环在队列真正 drain 时
    #   会由 queue_ended/sentinel 自行退出，所以把 ceiling 抬高只是"别提前砍"，
    #   不会让本来就跑完的轮次多花一秒。
    # ============================================================
    if bool(settings.scan_completeness_mode):
        try:
            _epoch = float(getattr(self, "_budget_epoch_ts", 0.0)) or time.time()
            _elapsed = max(0.0, time.time() - _epoch)
            _max_scan = float(settings.max_scan_time or 3600)
            _reserve = float(settings.attack_budget_reserve_s or 3600)
            _ceiling = max(0.0, (_max_scan - _elapsed) - _reserve) - 80.0
            _ceiling = min(_ceiling, float(_outer) - 80.0)
            if _ceiling > attack_budget:
                logger.info(
                    f"   [deadline] attack 预算按完整性模式放宽: {attack_budget:.0f}s → {_ceiling:.0f}s"
                    f"（全局剩余 {_max_scan - _elapsed:.0f}s − 后续阶段预留 {_reserve:.0f}s；"
                    f"队列 drain 即提前退出，不产生额外耗时）"
                )
                attack_budget = _ceiling
        except Exception:  # noqa: BLE001 - 预算放宽失败回退原自适应值，绝不阻断扫描
            audit_suppressed()
    self._attack_deadline_ts = time.time() + attack_budget
    logger.info(f"   [deadline] attack 阶段预算(自适应): {attack_budget:.0f}s | 待执行={_pending} worker={_worker} rt={_avg_rt_ms:.0f}ms 外层={_outer:.0f}s")
    # 调度信号量：worker 并发跑 _run_one_task，但真正调用任务体再限流一层。
    # 注：该 semaphore 与 _run_one_task 内部 rate_limiter/并发模型叠加后，
    # 瞬时出请求上限为 MAX_CONCURRENT * 每个引擎平均并发子请求（通常<=2）。
    execute_semaphore = asyncio.Semaphore(MAX_CONCURRENT)
    count_lock = asyncio.Lock()
    processed = 0
    last_reported = 0
    queue_ended = asyncio.Event()  # 策略3：sentinel 守望者触发后通知 worker 立即退
    async def _worker(worker_id: int):
        nonlocal processed, last_reported
        while True:
            if queue_ended.is_set():
                return
            # 2026-10-20（子代理 C）：全局 per-host 预算耗尽 ⇒ 提前收尾。
            # 原实现只退单任务，派发循环继续把剩余任务跑成 ran/0（整族静默 MISS）。
            # sweep 幂等：多 worker 同时命中只扫一次。
            if getattr(self, "_budget_exhausted_global", False):
                try:
                    await self._sweep_budget_exhausted_tasks()
                except Exception:  # noqa: BLE001 - 收尾失败不得让 worker 崩溃
                    logger.debug("suppressed exception (budget sweep)")
                queue_ended.set()
                return  # 派发循环就此退出：不再领任务、不再发起引擎调用
            # P3-9 背压：verify 待处理堆积超阈值时暂停取新任务（默认关：
            # settings.backpressure_enabled=False 恒放行，行为不变）
            try:
                from vulnclaw.core.backpressure import get_backpressure_gate
                _bp = get_backpressure_gate()
                _pending = getattr(self, "_pending_verify", None)
                if _bp.enabled and _pending is not None:
                    while not _bp.should_proceed(len(_pending)) and not queue_ended.is_set():
                        await asyncio.sleep(_bp.poll)
            except Exception:  # noqa: BLE001 - 背压为增强项，异常绝不影响 worker
                pass
            # 诊断 watchdog：记录每个 worker 当前所处阶段
            self._dbg_workers[worker_id] = "get_next"
            # 拿到真实 task_id → 不再用 time.time() 传假值
            full = await self.task_queue.get_next_full()
            if full is None:
                # 队列为空但尚未发 sentinel → 短暂退让（避免消费者“空转”抢锁）
                # 正常路径下 sentinel 守望者很快就会封队，这里等一下即退出
                await asyncio.sleep(settings.backpressure_poll_interval_s)
                continue
            task_id, task = full
            _pick_ts = getattr(self, "_task_pick_ts", None)
            if _pick_ts is None:
                _pick_ts = dict()
                self._task_pick_ts = _pick_ts
            _pick_ts.setdefault(task_id, time.time())
            # sentinel：让 worker 收到结束信号
            if isinstance(task, dict) and task.get("__done_sentinel__") is True:
                logger.info(f"   🏁 [w{worker_id}] 收到 sentinel，退出")
                return
            # _run_one_task 内会：获取下一个模型 → 限流 acquire → semaphore → 执行
            self._dbg_workers[worker_id] = f"run:{task_id}"
            logger.info(f"   ▶️ [w{worker_id}] pick {task_id} {task.get('engine', 'unknown')}/{task.get('param', '')}")
            try:
                result = await self._run_one_task(task, task_id, execute_semaphore)
            except asyncio.CancelledError:
                logger.warning(f"   ⛔ [w{worker_id}] worker 被 CancelledError 终止 (task={task_id})")
                raise
            except Exception as e:  # noqa: BLE001
                logger.warning(f"   ❌ [w{worker_id}] 任务异常: "
                               f"{task.get('engine', '?')}/{task.get('param', '')} - {e}")
                # 兜底完成标记，避免 pending 队列一直悬着
                try:
                    await self.task_queue.complete_task(task_id, success=False)
                except Exception:  # noqa: BLE001
                    audit_suppressed()
                continue
            # 并发安全计数 + 每 10 次日志
            async with count_lock:
                processed += 1
                # P6-4/AI 层3：动态引擎重选 —— 每 N 个任务，AI 看中间结果，微调停/增强
                if (processed > 0 and processed % 20 == 0
                        and getattr(self, "_ai_reshuffle_enabled", True)):
                    try:
                        await self._ai_reshuffle_engines(processed)
                    except Exception:  # noqa: BLE001 - 增强项异常不影响扫描
                        logger.debug("suppressed exception (ai reshuffle)")
                if processed - last_reported >= 10:
                    last_reported = processed
                    try:
                        # 策略6：5s TTL 缓存版，避免 1s 内重复取两次统计
                        stats = await self.get_rate_stats_cached()
                        model_stats = await self.get_model_stats_cached()
                        per_model = model_stats.get('per_model', {})
                        logger.info(
                            f"   📊 进度: {processed} 个任务 "
                            f"QPS: {stats['current_qps']:.1f}, "
                            # 2026-09-22（排查修复6）：加回验证批次摘取中的数量，避免"发现"数字跳水
                            f"发现: {len(self.findings) + len(self._pending_verify) + int(getattr(self, '_verify_inflight', 0) or 0)}"
                        )
                        if per_model:
                            logger.info(
                                f"   🔧 模型调用: "
                                f"{', '.join([f'{k}:{v}' for k, v in per_model.items()])}"
                            )
                    except Exception:  # noqa: BLE001
                        # 日志统计不应影响主流程
                        pass
            # 避免 pylint 抱怨"unused variable"：真实 result 已在 complete_task 中记录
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
            # 审计I3: 封板不再是"连续 2 次≈400ms"就广播——动态补测任务(param_mining
            # /live:*)延迟入队时 400ms 空窗会被误判为空 → 补测任务入队后无人消费。
            # 双条件：连续 2 次 drained 且 总观察时长 ≥ 1.0s；仍由 fail>=5 有界兜底。
            _MinObserve = 1.0
            while True:
                try:
                    drained = await self.task_queue.is_drained()
                    fail = 0
                except Exception as _qd:  # noqa: BLE001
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
                    # 给所有 worker 一人一个 sentinel（priority=0 最高优先级会立刻被弹出）
                    await self.task_queue.mark_production_done(num_consumers=MAX_CONCURRENT)
                except Exception as _mp:  # noqa: BLE001
                    logger.warning(f"⛔ [sentinel] 兑底广播 sentinel 失败: {_mp}")
                queue_ended.set()
    # ============================================================
    # 正式启动：N 个 worker + 1 个 sentinel 守望者
    # ============================================================
    workers = [asyncio.create_task(_worker(i)) for i in range(MAX_CONCURRENT)]
    guard = asyncio.create_task(_sentinel_guard())
    self._dbg_workers = {}

    async def _watchdog():
        """诊断 watchdog：每 30s 输出队列/worker 状态，用于定位静默挂起点。"""
        while True:
            await asyncio.sleep(settings.engine_bundle_cooldown_s)
            try:
                q = self.task_queue
                alive = sum(1 for w in workers if not w.done())
                # 调度审计A（兜底）：guard 异常退出且未广播，而队列已 drained →
                # 强发 sentinel，防止 worker 们永久空转、attack 阶段永不结束。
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
                    # 调度审计K（自愈）：滞留任务强制判失败并出队。
                    # 否则 pending 恒非空 → is_drained() 永远 False → sentinel 不广播
                    # → 所有 worker 永久空转 get_next，attack 阶段挂死（真扫实证：
                    # task_63 滞留 300s 即导致 queue=0/pending=2/drained=False）。
                    # 取舍：宁可把卡死任务判失败（后续可补测），也不让整阶段挂起。
                    _reaped = 0
                    for _tid, _age in _stale:
                        if _age <= 300:
                            continue
                        try:
                            await self.task_queue.complete_task(_tid, success=False)
                            _reaped += 1
                        except Exception:  # noqa: BLE001
                            audit_suppressed()
                        try:
                            self._task_pick_ts.pop(_tid, None)
                        except Exception:  # noqa: BLE001
                            audit_suppressed()
                    if _reaped:
                        logger.warning(
                            f"   🧹 [D1.3] 强制回收 {_reaped} 个滞留任务(>300s)，"
                            f"解除 drained 阻塞"
                        )
                logger.info(info)
            except Exception as e:  # noqa: BLE001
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
        # 2026-09-22（全流程排查修复5）：长驻协程甄别 —— 实测一轮扫描报警 200+ 次，
        # 栈集中 session_manager.py:596（15s Cookie 重载心跳）与 aio.py:235（连接池内部
        # 常驻协程），age 随扫描单调增长但**不是泄漏**。判据：同一栈定位连续 ≥3 轮出现
        # ⇒ 归类为长驻协程，降为一次性 INFO；之后仅对"新面孔"打 WARNING，真信号不再被淹没。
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
                # 回收已结束任务的记录（id 复用前清理，防 dict 无限增长）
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
                # 审计E: 宽限窗口不再是纯等待——主动消费并执行受保护补测任务，
                # 兑现 SP21.2 宽限意图（原实现：workers 已退出，补测任务无人消费，
                # 干等 45s 后被 fail_all_pending(protect=False) 直接判败=静默丢弃）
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
                    try:
                        await self._run_one_task(_g_task, _g_id, execute_semaphore)
                    except asyncio.CancelledError:
                        raise
                    except Exception as _ge:  # noqa: BLE001
                        logger.warning(f"   [grace] 补测任务异常 {_g_id}: {_ge}")
                        try:
                            await self.task_queue.complete_task(_g_id, success=False)
                        except Exception:  # noqa: BLE001
                            audit_suppressed()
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
        # sentinel guard 尽先于最新 worker 结束：一旦 drained 就广播 sentinel，
        # 等 guard 完成后，再 gather 所有 worker 正常退出
        await guard
        await asyncio.gather(*workers, return_exceptions=True)
    except Exception:  # noqa: BLE001
        # 任意异常：先全量 cancel，再上报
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
    # D2: 引擎目标域硬约束（fail-closed）——外域任务在被消费前剔除，不发任何请求。
    # 2026-10-09 核实（**曾据猜测加过豁免，已撤销**）：样本型任务（artifact_scan）的
    # target 是本地文件路径，本以为会被 D2 剔除，实测**不会** —— `_engine_task_target_allowed`
    # 在 `host = _host_of(target)` 为空时于 `:278` 直接 `return True, "目标无 host
    # （相对路径，交由请求层判定）"`。所以：
    #   ① 这里**不需要**任何 artifact 豁免（加了就是死代码 + 注释里的假声明）；
    #   ② 保留豁免反而**有害**：万一哪天样本任务的 target 被误填成 http(s) URL，
    #      豁免会让它整个绕过 D2（而该引擎是离线的，URL 对它毫无意义）——
    #      不豁免时 D2 才会把它逮住。
    # 该行为由 tests/test_re_static_guard.py 两条测试双向钉住：
    #   · test_artifact_tasks_pass_the_url_scope_gate_via_the_no_host_branch（路径放行）
    #   · test_d2_still_rejects_a_url_target_on_an_artifact_task（URL 仍被拒 ⇒ 没开洞）
    if settings.engine_target_scope_enforce:
        allowed, reason = _engine_task_target_allowed(self, task)
        if not allowed:
            # 2026-10-06 P0：剔除必须**有可见计数**，不能静默丢弃。
            # 静默丢弃 ⇒ 读者以为"没这类任务" ⇒ 与"✅ 已扫描而实际 0"同型。
            try:
                self._d2_dropped = getattr(self, "_d2_dropped", 0) + 1
                self._d2_dropped_hosts = dict(getattr(self, "_d2_dropped_hosts", {}))
                _h = _host_of(str(task.get("target", "") or ""))
                if _h:
                    self._d2_dropped_hosts[_h] = self._d2_dropped_hosts.get(_h, 0) + 1
            except Exception:  # noqa: BLE001 - 计数绝不阻断主流程
                pass
            logger.warning(
                f"   [D2] 越界目标剔除（累计 {getattr(self, '_d2_dropped', 0)}）: "
                f"{task.get('engine', '?')}/"
                f"{task.get('param', '')} target={str(task.get('target', ''))[:120]} ({reason})"
            )
            # 2026-10-24 账本：D2 剔除是**发包前**的越界剔除——任务从未 started，
            # 语义是 skipped(d2_out_of_scope)，不是 failed（原实现 success=False ⇒ failed）。
            _ledger_skipped(task_id, task, "d2_out_of_scope", "dispatch",
                            scope_reason=str(reason)[:300])
            if hasattr(self.task_queue, 'complete_task'):
                await self.task_queue.complete_task(task_id, success=False)
            return None
    # P6-4/AI 层3：动态引擎黑名单 —— 被 AI 判定为无效的引擎直接跳过（函数体顶层）
    _ai_bl = getattr(self, "_ai_engine_blacklist", set())
    if task.get("engine", "") in _ai_bl:
        # 2026-10-24 账本：AI 动态黑名单 = 判定"该引擎无价值"⇒ 任务从未执行（skipped），
        # 不是 finished（原实现 complete_task(success=True) 会打 finished，语义错）。
        _ledger_skipped(task_id, task, "ai_engine_blacklist", "dispatch",
                        engine_blacklisted=str(task.get("engine") or ""))
        if hasattr(self.task_queue, 'complete_task'):
            await self.task_queue.complete_task(task_id, success=True)
        return None
    # SP27: 指令消费——排除项过滤 + 重点(target)增强（--instruction 的 Focus/Out of scope）
    _ins_ctx = settings.instruction_context
    if _ins_ctx:
        _tgt = str(task.get("target", ""))
        if _ins_ctx.exclude and any(_k in _tgt for _k in _ins_ctx.exclude):
            logger.info(f"   ⏭️ [SP27] 指令排除命中，跳过任务: {_tgt}")
            # 2026-10-24 账本：指令排除 = 用户明确要求不扫 ⇒ 未执行（skipped），
            # 不是"执行完成(无发现)"。complete_task 保留（双事件口径）。
            # 命中键显式再算一次（生成器表达式是独立作用域，_k 不会外泄）。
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
            # 2026-10-24 账本：未执行 ≠ 失败。此任务从未进 _lifecycle（无 started），
            # 语义是 skipped(deadline_exhausted)；complete_task 仍保留（双事件口径）。
            _ledger_skipped(task_id, task, "deadline_exhausted", "deadline",
                            budget_s=round(float(budget), 1))
            if hasattr(self.task_queue, 'complete_task'):
                await self.task_queue.complete_task(task_id, success=False)
            return None
        _task_cap = float(settings.engine_task_timeout_s or 90)
        _task_cap_max = float(settings.engine_task_timeout_max_s or 240)
        # 自适应用时上限（2026-09-21，用户："不想再扫不完整"）：按「剩余预算 ÷ 剩余任务数 × 3」
        # 动态分配 —— 队列长时自动收敛（保整轮跑完），队列短时放宽（保单任务做透）。
        # 下限/上限均可配：ENGINE_TASK_TIMEOUT_S / ENGINE_TASK_TIMEOUT_MAX_S。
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
            # 2026-09-22（全流程排查修复1a）：engine_bundle 整体超时按引擎数放大 ——
            # 实测 305/1010（30%）超时任务全是 bundle（日志 engine=unknown）：bundle 内多引擎
            # 并发受全局 bundle_sem + 429 降速约束，90s 单任务上限对 bundle 不成立 ⇒ 判败时
            # bundle 内已跑出的结果一并丢弃 = 系统性漏检。仍受阶段剩余预算封顶。
            if task.get("type") == "engine_bundle":
                _bn = max(1, len(task.get("engines") or []) or 1)
                # 2026-10-21 修（exec-budget）：按引擎数放大后的墙钟**再封顶**到
                # engine_task_timeout_max_s(240)。此前 59 引擎的 bundle 可吃满整个
                # attack 阶段剩余预算（实测 2633s），单包就把整轮时间预算吸干。
                # 2026-10-22（R22）：bundle 内慢引擎已按倍率放大 _per_engine（见
                # _SLOW_ENGINE_BUDGET_MULT）⇒ 外层任务级 timeout 必须同步放大，否则
                # 单引擎 bundle（_bn=1）外层只有 90s，慢引擎的 180s 子预算永不可达。
                _slow_engines = [str(_e) for _e in (task.get("engines") or [])]
                _slow_mult_task = max(
                    [_SLOW_ENGINE_BUDGET_MULT.get(_e, 1.0) for _e in _slow_engines] or [1.0]
                )
                timeout = max(10.0, min(_task_cap * _bn * _slow_mult_task, budget, _task_cap_max))
                # 2026-11-08（D2）：外层墙钟必须容得下"内层下限 + 余量"，
                # 否则 clamp 的内层下限（10s）会击穿"外层 >= 内层 + 余量"不变量
                # （例：外层 15s ⇒ 内层被下限顶到 10s ⇒ 10+10 > 15）。
                # 抬外层下限而不是改 clamp：clamp 的下限语义被既有守卫钉死。
                _outer_floor = _BUNDLE_OUTER_MARGIN_S + _BUNDLE_INNER_FLOOR_S
                if timeout < _outer_floor:
                    timeout = min(_outer_floor, budget)  # 预算不足时以 budget 为准
                # 2026-11-07 修复（外层 >= 内层 + 余量）：把**最终**外层墙钟灌给 bundle 自身，
                # 由 _execute_engine_bundle 用 clamp_bundle_inner_budget 把内层压进这个数之内。
                # 为什么在这里而不是让 bundle 自己重算：上面这行是外层唯一的真值来源
                # （含 budget / _task_cap_max 两次 min），bundle 无法复原；两边各自乘倍率
                # 却不做大小比较，正是 R22 修复被静默截断的根因。
                task["_bundle_outer_timeout_s"] = float(timeout)
        else:
            # SP21.2: 动态补测任务在预算耗尽后仍给宽限窗口（可配，默认 45s）
            grace = float(settings.attack_dynamic_grace_s)
            timeout = max(10.0, min(60.0, grace))
            if task.get("type") == "engine_bundle":
                # 同上：grace 分支的 bundle 放大同样封顶到 engine_task_timeout_max_s。
                timeout = min(timeout * max(1, len(task.get("engines") or []) or 1), 300.0, _task_cap_max)
                # 2026-11-07：grace 分支此前**不乘** _slow_mult_task ⇒ 外层 max(10,min(60,120))=60
                # 对 sqli 内层 90×3=270 是 4.5 倍倒挂。同一注入点，bundle 侧统一钳制。
                task["_bundle_outer_timeout_s"] = float(timeout)
    else:
        timeout = float(settings.engine_task_timeout_max_s or 240)
        # 2026-11-08（D3）：此前这条分支（无全局截止）**不注入** bundle 外层墙钟
        # ⇒ bundle 侧 clamp 收到 outer=None ⇒ 内层回到 90×3=270 而外层只有 240
        # ⇒ 倒挂重演（外层先取消，内层 wait_for 一次都不触发）。
        if task.get("type") == "engine_bundle":
            task["_bundle_outer_timeout_s"] = float(timeout)

    async def _lifecycle():
        # 2026-10-24 阶段2 账本：started 事件 —— 真正进入执行（模型选择/限流/引擎调用）的起点。
        # 放在 _lifecycle 内首行：此前所有提前 return 分支（D2 剔除/AI 黑名单/SP27 排除/
        # deadline 耗尽）都不是"开始执行"，它们由 dropped/skipped 覆盖，不应算 started。
        ledger_emit("started", task_id=task_id,
                    engine=task.get("engine") or task.get("type"),
                    target=str(task.get("target") or task.get("url") or ""),
                    param=str(task.get("param") or ""),
                    source="phases_executor",
                    detail={"kind": str(task.get("type") or "task"),
                            "timeout_s": round(float(timeout), 1)})
        model = await asyncio.wait_for(self._get_next_model(), timeout=settings.subprocess_timeout)
        # acquire() 内部已按冷却/QPS 自行 sleep（封顶 _max_wait_time），无需调用方再 sleep
        await self.rate_limiter.acquire(model)
        async with semaphore:
            return await self._safe_execute_task(task)

    try:
        result = await asyncio.wait_for(_lifecycle(), timeout=timeout)
        if hasattr(self.task_queue, 'complete_task'):
            await self.task_queue.complete_task(task_id, success=True)
        self._task_pick_ts.pop(task_id, None)
        return result
    except asyncio.CancelledError:
        # 2026-10-25 P0-2：取消必须**显式落账本**，否则「被取消的任务」在账本里隐形。
        # 语义用 skipped(cancelled)：任务已开始（已有 started），但被外部中止。
        # 注意不能与 deadline_exhausted 混用 —— 那是"从未执行"（无 started）。
        try:
            ledger_emit("skipped", task_id=task_id,
                        engine=task.get("engine") or task.get("type"),
                        target=task.get("url") or task.get("target"),
                        param=task.get("param"),
                        source="phases_executor",
                        detail={"kind": "task_cancelled", "reason": "cancelled",
                                "also_completed": True})
        except Exception:  # noqa: BLE001 - 账本故障不得影响取消语义
            pass
        logger.debug(f"   [cancel] 任务被取消: {task_id}")
        if hasattr(self.task_queue, 'complete_task'):
            await self.task_queue.complete_task(task_id, success=False)
        self._task_pick_ts.pop(task_id, None)
        raise
    except asyncio.TimeoutError:
        # D8：预算/墙钟超时不得写粘滞墓碑（否则预算不足被固化成引擎不可用）。
        self._sticky_mark_failed(task, reason="task_timeout")
        # 2026-10-24 账本：任务级超时 = 任务没跑完（此处持有真实 task_id 形参）。
        ledger_emit("failed", task_id=task_id, engine=task.get("engine") or task.get("type"),
                    target=task.get("url") or task.get("target"), param=task.get("param"),
                    source="phases_executor",
                    detail={"kind": "task_timeout", "timeout_s": round(timeout, 1)})
        logger.warning(
            f"   [timeout] 任务执行超时 ({timeout:.0f}s), 判失败出队(不重试): "
            f"{task.get('engine', 'unknown')}/{task.get('param', '')}"
        )
        if hasattr(self.task_queue, 'complete_task'):
            await self.task_queue.complete_task(task_id, success=False)
        self._task_pick_ts.pop(task_id, None)
        return None
    except Exception as e:  # noqa: BLE001
        self._sticky_mark_failed(task)
        # 2026-10-24 账本：任务级异常（原实现只打 warning，账本查无此事）。
        ledger_emit("failed", task_id=task_id, engine=task.get("engine") or task.get("type"),
                    target=task.get("url") or task.get("target"), param=task.get("param"),
                    source="phases_executor",
                    detail={"kind": "task_error", "error": str(e)[:200]})
        logger.warning(f"   [error] 任务异常: {task.get('engine', 'unknown')}/{task.get('param', '')} - {e}")
        if hasattr(self.task_queue, 'complete_task'):
            await self.task_queue.complete_task(task_id, success=False)
        self._task_pick_ts.pop(task_id, None)
        return None
async def _execute_task(self, task: Dict) -> Optional[Dict]:
    task_type = task.get("type", "engine_check")
    # ------------------------------------------------------------------
    # 阶段⑤（2026-11-07）：调度权分级**观测**（零行为变更）。
    # ------------------------------------------------------------------
    # 为什么先只做观测：路线图 §5 要求『只有在留出集和代表性任务上稳定获益，
    # 才扩大主导范围』。当前默认 `SCHEDULING_TIER=deterministic` ⇒ 所有任务
    # 仍由确定性流程完成；这里只**记录判定结果**，攒三组对照的分母。
    # 真正的「把任务交给 LLM」需要模型侧产出 ExperimentSpec 并过执行器注册，
    # 属于后续阶段，不在本开关的语义内（本开关不改变谁执行）。
    try:
        from vulnclaw.ai.v100.scheduling_autonomy import (
            SchedulingTier,
            classify_task_autonomy,
        )
        from vulnclaw.core.settings import settings as _sa_settings
        # ⚠️ 直接属性访问（棘轮守卫禁止新增 `getattr(settings, "x", 默认)`）
        _decision = classify_task_autonomy(
            task, tier=str(_sa_settings.scheduling_tier or "deterministic"))
        _bucket = getattr(self, "_autonomy_decisions", None)
        if _bucket is None:
            _bucket = []
            self._autonomy_decisions = _bucket
        _bucket.append(_decision)
        # 阶段⑤：接 log_autonomy_decision（原零消费者，扫描发现后接上）
        try:
            from vulnclaw.ai.v100.scheduling_autonomy import log_autonomy_decision
            log_autonomy_decision(_decision, task)
        except Exception:
            pass
    except Exception:  # noqa: BLE001 - 观测失败绝不阻断派发
        audit_suppressed()
    if task_type == "global_scan":
        return await self._execute_global_scan(task)
    elif task_type == "artifact_scan":
        # 2026-10-09：样本型引擎（requires_artifact=True：re_static / mobile_static）的生产者
        # 入口。此前这两个引擎**没有生产者**，只能靠 `_known_unscheduled` 显式声明为
        # "有意不调度"——即"造好但跑不到"。本分支 + taskgen 的发射点把它们接上。
        return await self._execute_artifact_scan(task)
    elif task_type == "engine_bundle":
        # 2026-10-24 账本：bundle 真正执行的异常此前被 _safe_execute_task 兜底吞掉
        # （只剩 warning，账本查无"bundle 失败"事件）。此处打点后**原样回抛**，
        # 控制流零变更（CancelledError 不继承 Exception，天然穿透）。
        try:
            return await self._execute_engine_bundle(task)
        except Exception as _be_exc:  # noqa: BLE001
            ledger_emit("failed", task_id=_tid(task), engine="bundle",
                        target=task.get("url") or task.get("target"), param=task.get("param"),
                        source="phases_executor",
                        detail={"kind": "bundle", "error": str(_be_exc)[:200]})
            raise
    elif task_type == "batch":
        # P1-4: BatchProcessor 批量任务（一次 AI 调用判定多个子任务）
        return await self._execute_batch(task)
    elif task_type in ("engine_check", "api_check"):
        return await self._execute_engine_check(task)
    elif task_type == "cve_scan":
        # Z1.2：CVE 索引命中的高危 CVE 专项扫描（nuclei -id）
        return await _execute_cve_scan(self, task)
    elif task_type in {"stateful_flow", "multi_identity_compare", "openapi_spec_check"}:
        logger.warning(
            "Skipping phase-2 placeholder task type %s (framework stub, not yet implemented)",
            task_type,
        )
        return None
    else:
        logger.warning("Unknown task type: %s", task_type)
        # 2026-10-24 账本：任务类型不识别，任务从未执行。
        # 口径已知风险（已报父代理）：此处 _execute_task 是由 _lifecycle 调用的 ⇒ 该任务
        # **有 started**，若 task dict 带 task_id，再记 skipped 会让 I2
        # （dispatched == started + dropped/skipped(派发后)）多算 1；当前任务 dict 无
        # "task_id" 键（task_id 只是队列键）⇒ _tid(task)=None ⇒ 归无主事件，不进 I1/I2。
        # also_completed=True 标明调用点随后仍会 complete_task(success=True)。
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
    from vulnclaw.ai.v100.batch_processor import BatchProcessor
    bp = self.batch_processor
    if bp is None:
        bp = BatchProcessor(max_batch_size=settings.ai_batch_size)
        self.batch_processor = bp
    subtasks = task.get("tasks", [])
    if not subtasks:
        return None

    async def _run_one(sub: Dict):
        try:
            res = await self._execute_engine_check(sub)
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
# 2026-10-22（R22 实测 bundle 子超时 140 次：sqli 37 / cmdi 13 / deserialization 11 /
#   ssti 10 / nosql 10）：统一 _per_engine=90s 对慢引擎不够 —— 它们从『整包被外层砍掉』
#   变成『自己被 wait_for 砍掉』，同样零 finding。倍率来自 R20 metrics 各引擎实测耗时
#   （sqli 71s avg、ssti 44s、cmdi 21s、deser 18s）与 R22 子超时分布，取整档倍率。
#   上限仍受外层任务级 timeout（_task_cap_max=240s）约束 ⇒ 不会拖垮整轮。
_SLOW_ENGINE_BUDGET_MULT: Dict[str, float] = {
    "sqli": 3.0,               # R20 71s avg / R22 37 次 / R23 等锁后 3 轮 ⇒ 需 3×90=270s
    "ssti": 3.0,               # R20 44s avg / R22 10 次 / R23 ssti 子超时 1 次
    "cmdi": 1.5,               # R20 21s avg / R22 13 次
    "deserialization": 1.5,     # 基线错误回显需多轮变体
    "dotnet_deserialization": 1.5,
    "fastjson_deserialization": 1.5,
    "nosql": 1.5,               # R22 10 次
    "struts2_ognl": 1.5,        # 数学回显多探针
    "ssrf": 1.5,                # OOB 等待回调
    "lfi": 1.5,                 # 多路径变体
    "xxe": 1.5,
}
#: 外层 bundle 墙钟相对内层单引擎预算**必须**留出的余量（秒）。
#: 为什么必须有正余量（2026-11-07 复核，三种事故形态）：
#:   ① 默认 ENGINE_TASK_TIMEOUT_MAX_S=240（settings.py:840） vs sqli 内层 90×3=270
#:      ⇒ 外层 240 < 内层 270 ⇒ 内层 wait_for **永不可达**；外层先推开账本
#:      "task_timeout"（:1051），而 R22 想看到的 [Bundle] 子超时 warning 一条都不会出现。
#:   ② 生产 .env ENGINE_TASK_TIMEOUT_MAX_S=320 ⇒ 外层 270 == 内层 270 ⇒ 零余量，
#:      两个 wait_for 同时到点、外层先触发 ⇒ gather 整份被 CancelledError 砍掉，
#:      表现与修复前逐字相同（R22 的"慢引擎只废自己、其余结果保留"完全落空）。
#:   ③ 预算耗尽 grace 分支（:1002）外层**不乘** _slow_mult_task ⇒ 外层
#:      max(10,min(60,ATTACK_DYNAMIC_GRACE_S=120)) = 60，而内层 270 ⇒ 倒挂 4.5 倍。
#:   ⇒ 三者共同点：外层这个数从来不是内层的上界。本修正把内层压进外层之内
#:      （而不是抬外层上限），既保住"单包不得吃满阶段预算"的既有上限语义
#:      （test_sqli_deadline_budget.py:513 断言的正是这个上限），又让内层真正生效。
_BUNDLE_OUTER_MARGIN_S = 10.0
#: 内层单引擎预算下限（秒）：余量扣减不得把子预算压到做不完一次探测。
_BUNDLE_INNER_FLOOR_S = 10.0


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


#: 引擎兜底 wait_for 的额外宽限（秒）：_execute_engine_check 的兜底上限 = 剩余预算 + 8s
#: （引擎完全无视 deadline 卡死时才触发）。bundle 场景下这 8s 必须从**内层预算里预留**，
#: 否则引擎兜底上限会顶穿 bundle 的内层 wait_for —— 两者同时到点、外层先砍 gather，
#: 表现与 _BUNDLE_OUTER_MARGIN_S 处记录的"内层永不可达"事故逐字相同。
_ENGINE_FALLBACK_GRACE_S = 8.0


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
    # 2026-09-24：模式白名单保险丝 —— 任务生成侧有历史多路径（参数轮换/爬虫/参数挖掘/
    # extras 产线等），即便某条漏滤，执行层也不跑白名单外引擎（fail-closed 到"少跑"
    # 而非"多跑"，宁可少测不越模式承诺）。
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
        # 2026-10-03：区分"任务缺 engines 键"与"被白名单裁空"——原先两者都只 `return None`，
        # 而上层 `_safe_execute_task` 当"任务无结果"处理（不重试、不计数）⇒ 报告里看不出这个
        # 任务**从未跑过**。与 `modules/live_intake.py` 的空 bundle 同型（上游已修）。
        if not task.get("engines"):
            logger.error(
                "   [bundle] 任务缺 engines 键，判定未执行（不是'无漏洞'）: %s", str(task)[:200],
            )
            # 2026-10-24 账本：失败被降级为空的直接现场（原实现只打 logger.error）。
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

    # 见 docs/records/incidents/2026-09-19-bundle-semaphore-global-limit.md —— 原实现硬编码 2 **且缓存到实例** ⇒ 从"每 bundle 限 2"变成"全扫描限 2"，实测 526 个子协程卡在下方信号量获取处一行、队列推进仅约 3 任务/分钟。现改为可配置（`BUNDLE_ENGINE_CONCURRENCY`，默认 4），保持"全局闸门"语义；HTTP 仍受 RPS 全局限流二次约束。
    bundle_sem = getattr(self, "_bundle_engine_semaphore", None)
    if bundle_sem is None:
        _sem_limit = max(1, int(settings.bundle_engine_concurrency or 4))
        bundle_sem = asyncio.Semaphore(_sem_limit)
        self._bundle_engine_semaphore = bundle_sem

    # 2026-09-22（全流程排查修复1b）：单引擎子超时 —— 429 降速环境下单个慢引擎会拖死
    # 整个 bundle（外层判败后 bundle 内其它引擎已跑出的结果一并丢弃）。给每个引擎独立
    # wait_for：慢引擎只废自己，其余引擎结果保留（部分结果语义，与函数既有"单引擎异常
    # 不影响整个 bundle"一致）。
    # 内层预算 = 唯一计算点 bundle_inner_budget_s(...)，再**压进外层墙钟之内**。
    # 2026-11-07 修复（外层 >= 内层 + 余量）：此前这里独立乘倍率、外层（_run_one_task）
    # 各自算一遍，两边从不比较大小 ⇒ 外层 240/320/60 都可能小于内层 270 ⇒
    # 本段 wait_for 永不可达，R22 的"慢引擎只废自己、其余结果保留"完全落空（详见
    # _BUNDLE_OUTER_MARGIN_S 处的三种事故形态）。
    # outer 为 None（测试直接调用本函数）⇒ 不钳制，保持该入口既有语义。
    _per_engine = clamp_bundle_inner_budget(
        bundle_inner_budget_s(engines), task.get("_bundle_outer_timeout_s"))
    # 2026-11-08（D2）：clamp 的内层下限 _BUNDLE_INNER_FLOOR_S 在外层过小时会**击穿**
    # "外层 >= 内层 + margin"不变量（例：外层 15s ⇒ 内层被下限顶到 10s ⇒ 10+10>15）。
    # clamp 语义本身被既有守卫钉死不可改 ⇒ 这里在**使用侧**兜底压低内层。
    _outer_raw = task.get("_bundle_outer_timeout_s")
    try:
        _outer_val = float(_outer_raw) if _outer_raw is not None else None
    except (TypeError, ValueError):
        _outer_val = None
    if _outer_val is not None and _outer_val > 0:
        _per_engine = min(
            _per_engine, max(1.0, _outer_val - _BUNDLE_OUTER_MARGIN_S))

    async def _run_one(engine_name: str):
        # 2026-10-22（bundle_sem 等锁计时外漏点）：wait_for 必须包住信号量获取。
        # 旧写法等锁阻塞发生在 wait_for 计时之外 —— bundle 内 N 个引擎争抢全局
        # Semaphore(4)，排在后队的协程一直挂在取锁行上，90s 子超时**永不启动**；
        # 拿到锁的引擎反而在 84.5s 内正常返回 ⇒ 0 条「[Bundle] 子超时」warning，整份 gather
        # 只能被外层 wait_for(_lifecycle) 砍掉，全部 finding 蒸发（R21 /ssrf、/cmdi-blind）。
        # 现在等锁也计入同一 _per_engine 预算：锁拿不到就判该引擎子超时，其余引擎结果保留。
        # 2026-11-08（D1）：内层截止时间取"从派发起算"的绝对时刻 ⇒ 等锁消耗被算进去
        # （bundle_sem 全局闸门下后队引擎可能等很久），引擎据此收口自己的 deadline。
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
            # 2026-10-24 账本：单引擎子超时此前只留 warning，账本里查无此事。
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

    # 整改清单 item 3：外层取消（整扫中止/超时）时显式回收所有 _run_one 子协程，
    # 杜绝子任务以 "cancelling" 态堆积成孤儿协程。仅做取消回收、不加硬超时，
    # 避免误杀合法慢引擎导致漏检（fail-closed 优先于速度）。

    async def _one_locked(engine_name: str, inner_deadline: float) -> Optional[Dict]:
        async with bundle_sem:
            return await self._execute_engine_check({
                **task,
                "type": "engine_check",
                "engine": engine_name,
                "_bundle_inner_deadline_ts": float(inner_deadline),
            })

    gather_task = asyncio.gather(*(_run_one(name) for name in engines), return_exceptions=False)
    try:
        results = await gather_task
    except asyncio.CancelledError:
        gather_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await gather_task
        raise
    local_results = [
        {"engine": name, "result": result}
        for name, result in zip(engines, results)
        if isinstance(result, dict)
    ]
    if not local_results:
        # 2026-10-24 账本：所有引擎子结果都被超时/异常吞掉 ⇒ 该 bundle 判定从未发生。
        ledger_emit("skipped", task_id=_tid(task), engine="bundle",
                    target=task.get("url") or task.get("target"), param=task.get("param"),
                    source="phases_executor",
                    detail={"reason": "all_engines_failed", "kind": "bundle",
                            "engines": [str(_e) for _e in engines]})
        return None
    # A4.3: 工具输出裁剪——每条 evidence 超阈值截断，防止 nuclei/ffuf 千行输出撑爆 LLM token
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
    # T12: 收口到注册表（bundle.verdict），逐字保留、只换引用。
    from vulnclaw.ai.prompt_registry import render_or_fallback as _rof

    prompt = _rof(
        "bundle.verdict",
        "请一次性判断以下多个引擎检测结果。只返回 JSON 数组，每项包含 "
        "index、has_vuln(true/false)、confidence、evidence。\n"
        "检测结果\n{results}",
        results=json.dumps(evidence, ensure_ascii=False, default=str),
    )
    # 2026-10-22 R20：LLM 降级期（熔断/连续失败/rate limiter 高负载）不给 bundle
    # 预检下"非漏洞"判决 —— R20 实测 LLM 全程熔断（glm-5.3-flash finish_reason=length
    # 返空、zhipu/阿里云交替冷却 60s）时 4 条反序列化 + 8 条上传/LFI 被一票否决丢
    # 掉。降级期直接跳过预检，全部 finding 走 rules-only 语义（与"AI 判定失败"
    # 同口径），由 verify 阶段的 bundle 兜底分支按证据决定保留。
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
        # S2.1: 原地标注链信息（_pending_verify 与返回值共享同一 dict，
        # 拷贝式标注会导致最终报告丢失 chain_info——端到端实测发现）
        if isinstance(result, dict):
            try:
                result["chain_info"] = annotate_chain_info(
                    result, task.get("url") or self.target, str(task.get("param") or "")
                ).get("chain_info")
            except Exception:  # noqa: BLE001
                audit_suppressed()
    bundle_results = [item["result"] for item in local_results]
    # S1.2: 记录 bundle 首次执行结果（供 ReAct 深挖判断"本地判定模糊"）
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
    # 2026-10-24 账本：bundle 成功出结果（finished；engine 记首个，全列表在 detail.engines）。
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
# S1: ReActAgent 深挖阶段 —— V100=批量广度，ReAct=单点深度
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
    # 2026-10-22 R24 实证：全部模型额度耗尽（402/429）后，ReAct 深挖仍会照常启动，
    # 每个参数各自跑满 react_dive_budget，再叠加 Backoff/CircuitBreaker 重试，
    # 而阶段预算被 completeness 下限抬到 900s —— 结果是纯空转（R23 卡死 3h57m）。
    # 口径：LLM 全灭时**跳过**深挖并记账，而不是跑满预算什么都不产出。
    try:
        from vulnclaw.ai.core import LLMClient as _ReactLLMClient
        from vulnclaw.ai.core import get_configured_ai_models as _ReactGetModels
        _r_models = [m for m in _ReactGetModels() if m not in _ReactLLMClient._blocked_models]
        if not _r_models:
            logger.warning(
                "ℹ️ [ReActDive] LLM 全部不可用（黑名单=%s），跳过深挖（不做无效重试）"
                % (sorted(_ReactLLMClient._blocked_models),))
            return
    except Exception as _r_err:  # noqa: BLE001 - 门卫自身失败不得中断主链路
        logger.debug(f"[ReActDive] LLM 可用性探测失败（继续深挖）: {_r_err}")
    if not settings.enable_react_dive:
        logger.info("ℹ️ [ReActDive] 未开启（ENABLE_REACT_DIVE=false / 未传 --deep），跳过深挖")
        return
    # A2.3: 多 Agent 编排模式（角色化子 Agent + 共享黑板 + 竞争协作）优先
    if settings.enable_agent_roles:
        await self._run_multi_agent_dive()
        return
    candidates = self._collect_react_candidates()
    # 2026-11-08（D11）：ReAct 漏斗计数器此前**零写入点** ⇒ 终值恒 0
    # （与"报告 candidates=0 而实际候选有 20 个"直接矛盾）。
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

    # S3.2: 唤醒 ClueEngine——用 recon 发现的 URL 预生成线索并注入 Agent 决策候选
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
    for param in candidates[:max_params]:
        try:
            agent = ReActAgent(self.target, self.session, max_iterations=max_iters, focus_param=param, stage="execute")
            # S3.2: 注入 ClueEngine，使 _decide_action 读取上下文线索
            if clue_engine is not None:
                agent.clue_engine = clue_engine
            # 复用主链路已初始化的 memory（全局单例），避免二次阻塞初始化
            if getattr(self, "memory", None) is not None:
                agent.memory = self.memory
            report = await asyncio.wait_for(agent.run(), timeout=per_budget)
            total_merged += self._merge_react_findings(report, param)
        except asyncio.TimeoutError:
            logger.warning(f"⏰ [ReActDive] 参数 {param} 深挖超时（{per_budget:.0f}s），跳过")
            # 2026-10-24 账本：深挖超时（ReActDive 不属于任何任务，task_id=None 如实入账）。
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
    # ---- P1 任务 B（2026-11-07）：bundle 结果空时不再直接返回空 ----
    #
    # 旧实现 `if not bundle_results: return []` 把候选完全绑在 bundle 执行上。
    # 而 `_bundle_results` 只在 `_execute_engine_bundle` 真正跑完子引擎后才被填充
    # （见 :1530-1534）—— bundle 被模式白名单裁空、被预算砍掉、或整体超时，
    # 该字典就是空的 ⇒ 深挖整段跳过。这条与 AGENT_FUNNEL.md 记的
    # 「候选常空 ⇒ source=react_agent 0 条」是同一形态的第二个成因。
    #
    # 兜底口径（**只用 recon 已观测到的事实**，不猜、不臆造参数名）：
    #   · 有 finding 的参数（param_findings 非空）—— 本地规则已给出结论，值得解释；
    #   · recon 的 url_params / forms —— 真实观测到的参数名；
    #   · 无参端点的路径语义补参（_semantic_params_for_path，如 /sqli-blind → id）。
    # 三者都拿不到才返回空（既不空转，也不硬凑）。
    if not bundle_results:
        # 防御：`_collect_react_candidates` 现在**依赖一个新方法** `_react_fallback_params`，
        # 而它靠 `bind_phase_methods`（phases/__init__.py，按 `__all__` 绑定）挂到实例上。
        # 用**简单桩对象**直接调用本函数的既有测试/工具没有这个属性 ⇒ 会 AttributeError。
        # 这里退化为"取不到兜底就返回空"，与 B 之前的语义一致，绝不让新能力炸掉老调用方。
        _fb_fn = getattr(self, "_react_fallback_params", None)
        _fb = _fb_fn() if callable(_fb_fn) else []
        if _fb:
            logger.info(
                "ℹ️ [ReActDive] bundle 结果为空，改用 recon 观测参数兜底：%d 个候选", len(_fb))
        return _fb
    # 验收/调试：REACT_DIVE_FORCE=true 时跳过"模糊"门槛，把所有已执行参数交深挖，
    # 用于验证 ReActAgent 链路本身（默认关闭，不改变正常扫描行为）。
    if settings.react_dive_force:
        forced = [p for p in bundle_results if p]
        logger.warning(
            f"⚠️ [ReActDive] react_dive_force 已开启：跳过模糊判定门槛，"
            f"强制深挖 {len(forced)} 个参数（会产生真实 LLM 调用与审计记录）"
        )
        return forced
    if not settings.react_dive_on_candidates:
        # ---- 旧口径（逐字节保留）：不收集候选级信号，也不排序 ----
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

    # ============ 新口径：旧收集 + 候选级信号，合并去重后按增益/成本排序 ============
    # 先把 findings 按参数归拢：同一参数可能有多条 finding，评分按"最强的一条"取档，
    # 而不是多条累加 —— 累加会让"同一结论被重复记录"的参数虚高，与信息增益无关。
    param_findings: Dict[str, List[Dict]] = {}
    for f in getattr(self, "findings", []) or []:
        if not isinstance(f, dict):
            continue
        p = f.get("parameter") or f.get("param") or ""
        if p:
            param_findings.setdefault(p, []).append(f)
    # ---- A2（2026-11-07 复盘修）：高/中危参数**不再排除**，改为靠评分自然前置排队 ----
    #
    # 旧实现把 high/critical 参数从候选里**剔除**，理由写的是「深挖对它们没有边际信息
    # 增益（结论已形成）」。这句理由与 AGENT_FUNNEL.md 的实测**自相矛盾**：
    #   · `docs/reports/AGENT_FUNNEL.md` §4 主断点：`param_has_strong` 把引擎判出
    #     high/critical 的参数排除 ⇒ **候选常空** ⇒ 报告数 0 / source=react_agent 0 条；
    #   · settings.py:374 自证「引擎判出高危的参数会被排除，深挖候选常为空 → agent 线
    #     零产出、零审计」。
    # 更关键的是**语义**：深挖的价值恰恰是在高危参数上追利用链（SSRF→内网、上传→RCE），
    # 把最该深挖的对象排除，是"反向激励"（opus 原话见 :1644）。
    #
    # 为什么不直接删掉这段：`param_has_strong` 仍被下面两处 `continue` 使用——但已改为
    # **空集**（语义：没有任何参数因"已有强 finding"而被硬剔除）。保留变量而非删干净，
    # 是为了让"这里曾有过一道排除"在代码里可见，且让 `_collect_react_candidates_legacy`
    # 的旧口径（:1671 那段）继续使用同一个名字，避免两处语义漂移。
    #
    # 成本闸在哪里（A2 的安全边界，**没有新增配置项**）：
    #   ① `react_dive_max_params`（默认 3）——深挖前 N 个，硬截断；
    #   ② `react_dive_budget`（默认 150s）——每参数墙钟；
    #   ③ `_score` 的 `consequence` 给 critical/high 4.0/3.0（最高两档）⇒ 高危参数
    #      自然排在最前，占满这 3 个名额；低价值参数被挤在后面而不是被额外排除。
    #   ⇒ 换句话说：**准入不再额外排除，排序仍按信息增益**，预算由既有两道闸框住。
    param_has_strong: set = set()

    # severity → consequence（后果权重）：深挖的价值与"漏判代价"成正比。用 4/3/2/1/0.5
    # 的不等比档位（而非线性 5/4/3/2/1）是有意的：critical 候选一旦证实需要立即阻断，
    # info 即便证实也只是信息补全，两者不该在同一量级上竞争排序。
    consequence_weight = {
        "critical": 4.0, "严重": 4.0,
        "high": 3.0, "高": 3.0,
        "medium": 2.0, "中": 2.0,
        "low": 1.0, "低": 1.0,
        "info": 0.5, "信息": 0.5,
    }
    # 无 finding 的纯探索性参数落在这一档：没有任何已知后果，按最低已知档（low=1.0）给分，
    # 保证它们不会因为"bundle 结果为空"就排到有候选信号的参数前面。
    default_consequence = 1.0
    # "候选级"类型标记：本地判定停在这里 = "像是漏洞但没拿到证据"，正是深挖的目标。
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
        # consequence：该参数 finding 里的最高 severity 档（无 finding = 纯探索性参数）。
        # 为什么取最高而不是平均：一条 critical 候选的存在就足以让它排到前面，
        # 平均值会被同一参数里的噪声 finding 稀释掉真正的风险。
        if fs:
            consequence = max(
                consequence_weight.get(str(f.get("severity", "")).lower(), default_consequence)
                for f in fs
            )
        else:
            consequence = default_consequence
        # evidence_quality：已有 payload / evidence 素材 ⇒ 2.0。为什么翻倍：深挖入口成本
        # 里最贵的一段是"复现素材"（请求原文、响应片段、payload），已有素材说明深挖只需解释
        # 而非重新构造，单位预算的结论可信度更高。
        evidence_quality = 1.0
        for f in fs:
            if any(
                isinstance(f.get(k), str) and f.get(k).strip()
                for k in ("payload", "evidence")
            ):
                evidence_quality = 2.0
                break
        # uncertainty_reduction：带候选标记 ⇒ 2.0。为什么翻倍：标记本身说明本地判定已给出
        # 一个悬而未决的假设，深挖的产出直接消解这条不确定性（确认/证伪）；普通弱信号参数
        # 只是泛泛再看一遍，期望信息增益低得多。
        uncertainty_reduction = 2.0 if _is_candidate_signal(fs) else 1.0
        # cost：该参数在 bundle_results 里的结果条数（最少 1，避免除零）。为什么用执行条数
        # 当成本代理：条数越多意味着前面已花掉越多引擎调用/请求预算，继续深挖的边际成本越高；
        # 放分母使"已经很贵的参数"排后，把预算留给更便宜即高增益的参数。
        cost = max(1, len(bundle_results.get(param) or []))
        return consequence * evidence_quality * uncertainty_reduction / cost

    # 两类候选合并去重：键即参数名，纯探索性参数与候选级参数不会重复出现在返回列表里。
    scored: Dict[str, float] = {}
    # 1) 旧口径的探索性候选（无强 finding，且 bundle 结果为空或全 low/info）
    for param, results in bundle_results.items():
        if not param or param in param_has_strong:
            continue
        all_low = (not results) or all(
            str(r.get("severity", "low")).lower() in ("low", "info", "低", "信息", "")
            for r in results
        )
        if all_low:
            scored[param] = _score(param)
    # 2) 候选级信号参数（新口径补收）：不在 bundle_results 里也收 —— 本地规则已产出
    #    finding 就说明该参数值得解释，cost 按 0 条结果计为 1。
    for param, fs in param_findings.items():
        if not param or param in param_has_strong:
            continue
        if _is_candidate_signal(fs):
            scored[param] = _score(param)
    # 3) A2 补收：**high/critical 强信号参数**（2026-11-07）。
    #
    # 为什么必须有这一支：只把 `param_has_strong` 清空**不够** —— 上两支仍然把它们挡在外面，
    # 挡板是两道隐含的：
    #   ① 第 1 支要求 `all_low`（bundle 结果全 low/info）⇒ 有 High 结果的参数直接落选；
    #   ② 第 2 支要求 `_is_candidate_signal`（severity∈{medium,low} 或 type 含候选标记）
    #      ⇒ High/Critical 天然不满足。
    # 实测（本仓库，`_collect_react_candidates` 桩跑）：去掉 `param_has_strong` 后候选取到
    # `['q', 'safe']`，`id`(High) / `url`(Critical) **仍然缺席** —— 这正是 A2 只清排除项
    # 会犯的"改了但没生效"（本项目历史上反复出现的缺陷族）。
    #
    # 排序无需新逻辑：`_score` 的 consequence 档位已给 critical=4.0 / high=3.0（最高两档），
    # 叠加 evidence_quality(2.0，有 payload/evidence 素材) 后自然排在最前，
    # 占满 `react_dive_max_params`（默认 3）名额——预算仍由既有两道闸框住。
    for param, fs in param_findings.items():
        if not param:
            continue
        if param in scored:
            continue
        if any(str(f.get("severity", "")).lower() in ("high", "critical", "严重", "高") for f in fs):
            scored[param] = _score(param)
    # 按 score 降序返回；同分时保持 bundle_results 插入序（sorted 稳定），
    # 使相同增益下优先解释"先被执行到"的参数，结果可复现。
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

    # ① 已有 finding 的参数（本地规则已给出结论 ⇒ 最值得解释）
    try:
        for f in (getattr(self, "findings", None) or []):
            if isinstance(f, dict):
                _add(f.get("parameter") or f.get("param"))
    except Exception:  # noqa: BLE001 - 兜底绝不阻断深挖阶段
        audit_suppressed()

    # ② recon 真实观测到的参数名（url_params / forms）
    # ③ 无参端点按路径语义补参（与 taskgen 共用同一张 _SEMANTIC_PATH_PARAMS 表）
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
                        from vulnclaw.ai.v100.phases.phases_taskgen import _semantic_params_for_path
                        for _p in _semantic_params_for_path(_cu):
                            _add(_p)
                    except Exception:  # noqa: BLE001 - 语义表缺席时只用前两源
                        audit_suppressed()
    except Exception:  # noqa: BLE001 - 兜底绝不阻断深挖阶段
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
# S2: 跨引擎攻击链路由（chain_router）
# ------------------------------------------------------------------
#: 链能力 → 具体执行器方法名（**唯一派发表**）。
#: 加一条新链只需两处登记：① planning/capabilities.CHAIN_CAPABILITIES 里加一条依赖路径
#: （requires → produces，且末步产出**影响事实** access:/written:/finding:）；② 这里加一条
#: capability_id → 执行器方法名。**派发逻辑本身不改**（见 _run_chain_router）。
#: 为什么按路径**末步**派发：前置步骤是链的"依赖证据"，末步才是真正要执行的动作。
_CHAIN_EXECUTORS: Dict[str, str] = {
    # ---- 中间步（2026-10-28 补：此前判为"能力缺口"，实为可观测）----
    # `chain:ssrf_reach_intranet` 的效果是「能打通内网服务」——
    # 这**可以**由 OOB 回连被观测到证明（服务端真的发出了出站请求）。
    # 之前误判为"中间步效果无法观测"，故一直没有执行器；
    # 实际上 OOB 通道（`oob_channel`）已具备完整闭环能力，
    # 只是没人把它接到这一步上。现补上。
    "chain:ssrf_reach_intranet": "_chain_ssrf_reach",
    # `chain:upload_artifact_reachable`（产物可取回）由 `_chain_upload`
    # 的第 1 层判据覆盖；单独登记会形成两套判据，故**不**单列执行器。
    # ---- 末步（有 impact，必须可执行）----
    # SSRF 依赖路径末步：内网服务可达性 / Redis 未授权判定（影响：access:internal_service）
    "chain:ssrf_internal_access": "_chain_ssrf",
    # 上传依赖路径末步：产物被服务端解析执行（影响：access:webshell）
    "chain:upload_exec_impact": "_chain_upload",
    # 2026-11-07（阶段④ 第 5 条链）：跨身份绑定验证。
    # 为什么必须同时登记执行器：只加 Capability 不加这里 ⇒ `_run_chain_router`
    # 查到 `method_name` 为空直接跳过 ⇒ 该能力永远不执行 = 死链
    # （这正是本项目「注册 ≠ 接线」的历史缺陷族）。
    "chain:identity_binding_check": "_chain_identity_binding",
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
    except Exception:  # noqa: BLE001 - 渲染失败不得影响派发
        return ""


def _chain_paths_for(findings) -> List[Dict]:
    """求「证据支撑的依赖路径」（能力层故障一律 fail-open 成空表 ⇒ 调用方走兼容兜底）。"""
    try:
        from vulnclaw.ai.v100.planning.capabilities import (
            build_capabilities,
            parse_chain_paths,
        )

        return list(parse_chain_paths(
            capabilities=build_capabilities(None, findings),
            findings=findings,
        ) or [])
    except Exception as exc:  # noqa: BLE001 - 路径解析失败绝不阻断扫描（退回字符串匹配）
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
        from vulnclaw.ai.v100.planning.capabilities import path_is_evidence_backed

        dispatched = set()
        for path in paths:
            # astra 硬闸：无证据支撑（有步缺证据 / 未演示影响）⇒ 整条不产出、不派发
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
            # 阶段④（2026-11-07）：执行器返回成功 ≠ 该步骤的结论成立。
            # 路线图 §4：『执行器返回成功，只表示动作完成；只有验证器通过，才能
            #   生成供下游消费的事实。』
            # 这里对**末步能力**过一遍验证器：未声明 verifier 或验证未通过 ⇒
            # 记 ineligible（不生成已证事实），但仍保留执行器产出供人工复核 ——
            # 绝不因此丢弃已收集的证据（与"fail-closed 但不丢证据"一致）。
            _res = await executor(findings[finding_index])
            chained += (_res if isinstance(_res, int) else 0)
            try:
                from vulnclaw.ai.v100.planning.capabilities import (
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
                        except Exception:  # noqa: BLE001 - 记账不得阻断派发
                            audit_suppressed()
                    else:
                        logger.info(
                            "   ✅ [ChainRouter] %s 已获验证 ⇒ 已证事实: %s",
                            goal, "/".join(_verdict.get("proven_facts") or []),
                        )
            except Exception as _v_exc:  # noqa: BLE001 - 验证层故障不得中断链路由
                logger.debug(f"[ChainRouter] 能力验证跳过（{_v_exc}）")
    else:
        logger.debug("[ChainRouter] 能力图未解析出依赖路径，退回既有字符串匹配派发")
        # P2-4（2026-11-05）：兜底分支此前**完全没有证据闸** ——
        # 只要 type 里含 "ssrf" 就直接派发执行器，哪怕这条 finding 已被判误报、
        # 或是「疑似」型且没有任何原生验证信号。也就是说：能力图路径解析一失败
        # （fail-open 成空表），整条"无证据不得派发"的判据就静默失效了 ——
        # 越是不确定的时候，闸反而越松，这是方向性错误。
        # 现在兜底分支也过同一把闸（`seed_is_usable`：误报/疑似无原生信号 ⇒ 跳过）。
        try:
            from vulnclaw.ai.v100.planning.capabilities import seed_is_usable
        except Exception:  # noqa: BLE001 - 口径模块不可用时按旧行为（不阻断扫描）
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

        # 注入：把带唯一 token 的回调地址打进目标参数
        try:
            attack_url = build_attack_url(url, param, callback_url, "")
            await async_get(attack_url, session=self.session, timeout=8,
                            no_retry=True)
        except Exception as exc:  # noqa: BLE001 - 注入失败 ⇒ 该步不成立
            logger.debug(f"[ChainRouter] 中间步注入失败: {exc}")
            return 0

        # 等待回连（短窗口：这是"是否出站"的判定，不是长轮询场景）
        try:
            # 真实 API 是 `wait_for_interaction`（返回命中列表），
            # 传 target 让熔断/封禁判定生效（不为注定无回连的目标等满窗口）。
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
        # 把这次证明留在 finding 上，供末步/报告引用（不改 status）
        try:
            finding["chain_oob_reach_confirmed"] = True
            finding["chain_oob_token"] = token
        except Exception:  # noqa: BLE001 - finding 可能是只读映射
            pass
        return 1
    except Exception as exc:  # noqa: BLE001 - 整步异常 ⇒ 不成立，不炸链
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
    # 本进程自己的 OOB 监听器**不是**内网目标：只留诊断，绝不发探测、绝不产出 finding
    own = [a for a in intranet_addrs if is_scanner_own_endpoint(a)]
    if own:
        logger.debug(
            "[ChainRouter] 跳过本进程 OOB 监听地址（不构成内网可达）: %s" % ", ".join(own))
    candidates = [a for a in intranet_addrs if not is_scanner_own_endpoint(a)]
    # P2-1（2026-11-05）：把中间步 `_chain_ssrf_reach` 的 OOB 回连证据**接进判据**。
    # 此前这里三个 callback 参数**硬编码 None** ⇒ `assess_ssrf` 第 1 层「因果绑定」
    # 恒缺 ⇒ 无论 OOB 是否真收到回连，末步都不可能 PROVEN ⇒
    # 「跨引擎攻击链」在真执行路径下永远产不出任何 SSRF 链式 finding
    # （中间步辛苦证明的 `chain_oob_reach_confirmed` 从来没有消费者）。
    # 现口径（只采用**本次同一条 finding 上**的实测记录，绝不凭空造 token）：
    #   · `chain_oob_reach_confirmed is True` 且 `chain_oob_token` 非空
    #     ⇒ expected/observed 都用该 token（`wait_for_interaction(token)` 命中即等价绑定）；
    #   · `callback_source` 必须是接收端自己的登记名（`oob`）——
    #     刻意**不**写 scanner/self/relay/browser：那四个值在 assess_ssrf 里是
    #     "非目标服务端发出"的否定证据，会把结论直接打成 DISPROVEN。
    oob_token = ""
    try:
        if bool(finding.get("chain_oob_reach_confirmed")):
            oob_token = str(finding.get("chain_oob_token") or "").strip()
    except Exception:  # noqa: BLE001 - finding 可能是只读映射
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

            # 目的地的**内网属性**必须由可信证据绑定，而不是"地址长得像内网"。
            # 当前能力下能拿到的最强证据：目标确实对我们指定地址返回了响应体，
            # 且该地址既非公网也非本进程监听器。仍不足以证明"服务端出站"
            # （可能是目标侧回环），故 internal_verified 保守取 False，
            # 只有 OOB 关联标记命中时才由上层提升。
            role = classify_endpoint_role(addr)
            internal_verified = role in ("private", "loopback")
            verdict = assess_ssrf(
                attempt_id=str(finding.get("finding_id") or ""),
                target_url=url,
                parameter=param,
                evidence_text=evidence,
                # 只有本次 finding 上已确认的 OOB 回连标记才填（见上方 P2-1 说明）。
                # 没有标记 ⇒ 三个参数保持 None ⇒ 第 1 层因果绑定不成立 ⇒ 不产出 finding。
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
                # 判据结论留痕（含**未成立**的结论）—— "没测出来"本身是要留的证据。
                # 落到与假设台账同一份 append-only 流，使「观测→判据→结论」可追溯。
                try:
                    from vulnclaw.core.hypothesis import record_claim_verdict

                    record_claim_verdict(verdict, target=url,
                                         extra={"probe": "chain_ssrf",
                                                "destination": addr})
                except Exception as _re:  # noqa: BLE001 - 留痕失败不影响判定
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
                # server_side_callback_observed：只证明出站，不升级严重性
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

    # 四腿观测必须由**调用方/执行链**真实采集并挂在 finding 上；本执行器
    # **绝不凭空造腿**（那会让 reportable 恒真 = 全仓最典型的假阳性来源）。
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
        except Exception:  # noqa: BLE001 - 记账不得阻断链路由
            audit_suppressed()
        return 0

    try:
        verdict = evaluate_four_legs(legs_raw)
    except Exception as exc:  # noqa: BLE001 - 判据异常 ⇒ 未证，绝不当成功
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

    # 四腿齐备且各自成立 ⇒ 绑定可被绕过（影响面：越权读/写）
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
    except Exception as exc:  # noqa: BLE001 - 入账失败不得阻断链路由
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
    # 上传回执：引擎若提供了产物定位与内容哈希，才可能进入第 1/2 层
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
            # 判据结论留痕（含未成立的）—— 与 SSRF 侧同一纪律
            try:
                from vulnclaw.core.hypothesis import record_claim_verdict

                record_claim_verdict(verdict, target=u,
                                     extra={"probe": "chain_upload"})
            except Exception as _re:  # noqa: BLE001 - 留痕失败不影响判定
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
# A2: 多 Agent 协作（角色化子 Agent + 共享黑板 + 竞争协作 + 冲突消解）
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
                # A2.4: 取先确认者，其余取消（控制重复成本）
                tasks = [asyncio.create_task(a.run()) for a in agents]
                done, pending = await asyncio.wait(
                    tasks, timeout=per_budget, return_when=asyncio.FIRST_COMPLETED
                )
                for t in pending:
                    t.cancel()
                # 审计P（孤儿协程根治）：cancel() 只是"发起取消请求"，协程要运行到
                # 下一个 await 点才真正结束、finally 才会执行。不 await 的话任务会
                # 停在 cancelling 状态持续堆积——真扫实证 D1.1 报的 217 个孤儿协程
                # 正来源于此（每个参数的竞争协作都留下一批未回收 task）。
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
        # 2026-09-17：把 recon 技术栈带进来，获得两层增益：
        #   ① `tech_stack` → tags：模板面收窄到与目标技术相关，显著减少无关请求；
        #   ② `pick_workflow` → 技术栈命中本地同名 workflow 时（本地 207 个之一），
        #      改走 Nuclei 的**多步攻击链**（版本探测 → 对应 CVE → 后续利用）。
        # 优先级说明：CVE 线本身有**明确的 cve_ids 目标**，不应被 workflow 抢走 ——
        # 把"精确打某个 CVE"换成"跑整条链"既贵又偏离意图，故仅在无 cve_ids 时才用 workflow。
        # （本函数入口已对空 cve_ids 提前 return，此处的条件是为将来复用留出的显式守卫。）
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
        if not results:
            logger.info(f"🎯 [CVE任务] 未命中（{len(cve_ids)} 个 CVE 模板均无匹配）")
            return None
        for item in await verify_nuclei_with_ai_async(results, target):
            if item.get("ai_verdict") != "真实漏洞":
                continue
            ftype = f"CVE: {item.get('template') or item.get('info') or '未知'}"
            if self._dedup_key({"url": item.get('url', target), "type": ftype}) in self._seen_ut:
                continue
            finding = {
                "type": ftype,
                "severity": item.get("severity", "High"),
                "evidence": item.get("matched", "")[:200],
                "url": item.get("url", target),
                "source": "cve_index_nuclei",
                "confidence": "high",
                "ai_reason": item.get("ai_reason", ""),
            }
            # A8.2：命中 CVE 即生成 PoC / 复现命令（nuclei -id 即权威 PoC）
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


# 2026-10-20（工单 H）：这些目标级引擎的**判定判据就长在 query 里**，把 query 剥掉
# 等于把判据一起剥掉 —— IDOR 的 _extract_id_params 靠 parse_qs 取 id 参数（auth_idor_engines.py:406），
# 业务不变量的 derive_facts 靠 query 里的金额/券码等数值与字面量识别适用不变量（core/business_invariants.py:1185）。
# 判定依据是**引擎名**，不是 URL 路径：靶场/业务路径不写死进生产代码。
_QUERY_SENSITIVE_ENGINES = frozenset({"idor", "business_probe"})

# 2026-10-22 R23：IDOR 全局扫描的**默认探针参数名**。与 IDOREngine.ID_PARAMS 首选项、
# phases_taskgen._ID_PARAM_HINTS 的兜底值三者同源（都取 "id"），改一处不会漂移。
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
                # keep_query 时只去尾斜杠：query 是判据的一部分，不能碰。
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
    for key in ("js_endpoints", "apis", "found_dirs", "crawled_endpoints", "ws_endpoints"):
        for u in brief.get(key, []) or []:
            # 2026-10-20：端点池的**权威形态**是 merge_endpoints() 产出的
            # {"url": ..., "params": [...]}（core/utils.py:4712），且 merge_endpoints
            # 明确允许"URL 不带 query 但 params 有值"（url 常已 split('?')）。
            # 原实现只读 u["url"] 再要求 URL 自带 query ⇒ dict 的 params 被整列丢弃，
            # 这类端点**一个 (url,param) 对都不产生** ⇒ 兜底分支"进了但一次 check 都没调"
            # ⇒ 仍 record_run(findings=0)，账本读作「查过、无漏洞」。
            # 铁律不动：只接受池里**显式声明**的 params，绝不由路径猜参数名。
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
                    continue  # 无 query 且池内无显式 params：跳过，不猜参数
                params = [k for k, _ in parse_qsl(_sp.query, keep_blank_values=True)]
                # query 在前（保 URL 出现顺序），池内显式 params 追加，统一去重。
                params = list(dict.fromkeys(params + _dp))
            except Exception:  # noqa: BLE001 - 坏 URL 直接跳过
                continue
            # 去重参数名后截到上限（按 URL 出现顺序）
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
        # 生产者漏填路径 = taskgen 缺陷，必须可见（不静默 return）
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
    start = time.monotonic()
    # 见 docs/records/incidents/2026-09-20-coverage-ledger-global-scan-gap.md —— 目标级引擎走本路径（`engine.scan`），此前完全不记账 ⇒ coverage 只有 32 row 而实际执行 41 个，已产出 finding 的引擎也被判成 never_ran。此处补齐与 `_execute_engine_check` 同口径的旁路记账（异常零传播）。
    _gc_ledger = None
    try:
        from vulnclaw.core.coverage import get_coverage_ledger

        _gc_ledger = get_coverage_ledger(target=str(target))
    except Exception:  # noqa: BLE001 - 记账不可用绝不影响扫描
        _gc_ledger = None
    # E1: 增量扫描——跳过上次已扫全局引擎
    # P5-1: 续扫模式下（_resume_skip_done）复用同一跳过逻辑，避免重扫已扫引擎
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
        # ⚠️ 2026-10-08 修缺陷 A（High）：`mark_task_done` 原在此处（**await 之前**）调用
        #   ⇒ 引擎抛异常/ 超时也会被写进 checkpoint 的「已完成」表
        #   ⇒ 下次 `load_done_tasks()` 读回它⇒ `_incremental_scanned.update(done)`
        #   ⇒ **这次失败的活永远不会被重试，且没有任何日志说它被跳过了**。
        #   改法：**防重复（`_incremental_scanned`，本轮语义）留在执行前**，
        #   **记完成（`mark_task_done`，跨轮次持久化）移到执行成功之后**。
        #   ⚠️ 两者语义不同，勿混改（混改会引入新缺陷）。
        _cp = getattr(self, "_checkpoint", None)
    else:
        # ⚠️ 2026-10-09 修 P0（既有缺陷，非本轮引入）：`_cp` 原先**只在上面那个 `if` 块内
        #   绑定**（缩进 8），而它唯一的读取点在下面 `try` 内、该 `if` 块**之外**
        #   ⇒ 当 `settings.incremental_scan` 为假（**默认值**：`config/settings.py:508`
        #   `incremental_scan: bool = Field(False, alias="INCREMENTAL_SCAN")`；实测本项目
        #   `.env` 未设该键、运行时读到 `False`）且 `_resume_skip_done` 为假时，
        #   `_cp` **从未绑定** ⇒ 首次读取即
        #   `UnboundLocalError: cannot access local variable '_cp' where it is not associated with a value`。
        #   ⚠️ 真实后果远不止"崩一下" —— 那个读取点在 `await engine.scan(...)` **之后**
        #     ⇒ 引擎**真的跑了、请求真的发出去了**，然后：
        #       ① `if results:` 整块不执行 ⇒ **该引擎本轮全部 findings 被丢弃**；
        #       ② `_record_engine_metric(..., hit=bool(results))` 不执行，except 分支把它
        #          记成 `hit=False, error=True`；
        #       ③ `_gc_ledger.record_run(...)` 不执行，改走 `record_failed(...)`；
        #       ④ 日志把责任推给引擎：`全局扫描 X 失败: cannot access local variable '_cp'...`
        #          —— **引擎其实成功了，被吞的是产出**。
        #   ⇒ 默认配置下**每一个**目标级引擎（静态登记 40 个）都零产出。这与
        #     `docs/records/incidents/2026-09-19-global-scan-batch-swallowed.md` 记的是
        #     **同一个失败模式**（异常被外层 `except` 吞成"全局扫描 X 失败"并丢弃整批结果）。
        #   ⇒ 改法：补上 `else` 分支把 `_cp` 绑成 `None`，即**与 `_execute_engine_check`
        #     里 `_cp2` 的既有写法对称**（见下方该函数 `if ...: _cp2 = getattr(...)` /
        #     `else: _cp2 = None`）—— 那是作者意图的直接证据：「只在增量/续扫模式下记完成」。
        #     刻意**不**改成无条件绑定：那会让默认模式也开始写 checkpoint，
        #     属于本修复之外的**行为变更**（此处只修 P0，不顺手改语义）。
        #   ⇒ 覆盖：`tests/` 原先对该路径**零行为覆盖**（全量 3948 项全绿也没抓到它）；
        #     已补 `tests/test_defect_a_mark_done_timing.py::TestGlobalScanKeepsEngineOutput`，
        #     并实测「撤掉本修复 ⇒ 该测试变红、恢复 ⇒ 变绿」。
        _cp = None
    _fallback_used = False
    try:
        # 2026-10-09：目标级引擎同样补传 `authorities`（本轮**显式授权**目标集，
        # 与 `_engine_task_target_allowed` 的 ② 同源，见 `_scan_authorized_hosts`）。
        # 起因：`ad_enum`（内网/AD 枚举）是严格 fail-closed 的引擎 —— 它要求
        # 「上界 ∧ 显式 authorities」缺一不可（与 D2 门同一条铁律）。此前本路径不传
        # authorities ⇒ ad_enum 每轮都被调起、每轮都被拒绝：**零产出，却在 coverage
        # 账本里记成"该引擎已跑"** = 静默的能力膨胀（本项目反复出现的「声明≠现实」）。
        # 补传后它才真正按「显式目标」工作；越界目标依旧被它自己的 `_authorize` 拒绝。
        # ⚠️ 安全性：实测静态登记的 40/40 个全局引擎 `scan` 签名均含 `**kwargs`
        #   （探针 `_runtime_cache/verify/_probe_scan_signatures.py`：会因该 kwarg
        #   TypeError 的引擎数 = 0）⇒ 对既有引擎**零行为影响**，它们只是多收一个不用的 kwarg。
        # 2026-10-19：check()-only 引擎兜底 —— 注入族引擎（sqli/cmdi/ssti/nosql/rfi）
        # 只实现 `check()`（参数级范式），未覆写 `scan` ⇒ 走上面的 `engine.scan` 只会命中
        # `BaseEngine.scan` 的 `return []`（engines/base.py:660），**恒零产出**。判据沿 MRO：
        # 仅当除 BaseEngine 外没有任何类在 `__dict__` 里定义 `scan`、且引擎有 `check` 时
        # 才走兜底 —— 有覆写的引擎行为完全不变。
        _scan_overridden = any(
            "scan" in getattr(_cls, "__dict__", {})
            for _cls in type(engine).__mro__
            if _cls is not BaseEngine
        )
        if not _scan_overridden and hasattr(engine, "check"):
            # 兜底：遍历 recon 端点的 query 参数，逐 (url, param) 调 engine.check，
            # 记账口径与 _execute_engine_check 对齐（_total_engine_calls /
            # _record_engine_metric / coverage ledger）。无 query 的端点跳过（不猜参数），
            # 上限见 settings.global_check_max_endpoints / global_check_max_params_per_endpoint。
            results = []
            _fallback_used = True
            _pairs = _check_only_global_pairs(self)
            if not _pairs:
                # 2026-10-24 账本：check-only 引擎拿到 0 个可测 (url,param) ⇒ 全组被跳过
                # （饥饿判据/无 query 端点等），该引擎本轮零产出但日志层只见 info 汇总。
                ledger_emit("skipped", task_id=_tid(task), engine=engine_name,
                            target=str(task.get("target", "")), param=None,
                            source="phases_executor",
                            detail={"kind": "check_only", "reason": "starved_no_pairs"})
            for _url, _param in _pairs:
                _t0 = time.monotonic()
                try:
                    _normal = await _fetch_normal_response(self, _url)
                    # 2026-10-31 修（SSI/EL 报错页自证 FN）：原用 `_baseline_unusable`
                    # 判定后把 5xx 基线整份抹成 (0,"",{}) ⇒ 引擎拿不到报错页正文 ⇒
                    # "裸 GET 即 5xx 且含引擎特征串"这类端点（8791 /api/ssi、/api/el）
                    # 的唯一证据源被结构性抹掉。这里改判"有没有服务端字节"：非 200
                    # 但有真实正文的报错页照常下发，仅传输层哨兵/空正文才抹成空基线。
                    # diff 类安全不受影响：engines/base.py::has_response_diff 对非 200
                    # 基线有自己的不可比保护（见 L596-615）。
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
                    if _res:
                        _res.setdefault("engine", engine_name)
                        _res.setdefault("parameter", _param)
                        _res.setdefault("url", _url)
                        results.append(_res)
                except asyncio.TimeoutError:
                    self._record_engine_metric(
                        engine_name, time.monotonic() - _t0, hit=False, timeout=True
                    )
                    # 2026-10-24 账本：check-only 兜底单参数超时（check() 只实现参数级范式，
                    # 该参数未被测完 = 失败，不是"没问题"）。
                    ledger_emit("failed", task_id=_tid(task), engine=engine_name,
                                target=_url, param=_param, source="phases_executor",
                                detail={"kind": "check_only", "reason": "check_timeout"})
                except Exception as _e:  # noqa: BLE001 - 单参数失败不拖垮整批
                    self._record_engine_metric(
                        engine_name, time.monotonic() - _t0, hit=False, error=True
                    )
                    logger.debug(f"   ⚠️ check 兜底 {engine_name} {_param}@{_url} 失败: {_e}")
                    # 2026-10-24 账本：check-only 兜底单参数异常。
                    ledger_emit("failed", task_id=_tid(task), engine=engine_name,
                                target=_url, param=_param, source="phases_executor",
                                detail={"kind": "check_only", "reason": "check_error",
                                        "error": str(_e)[:200]})
            if _pairs:
                logger.info(
                    f"   🔎 check()-only 兜底 {engine_name}: {len(_pairs)} 个 (url,param) 对"
                )
        elif engine_name == "info_leak":
            max_paths = task.get("max_paths", settings.max_paths)  # 2026-10-03：兜底 150 → settings，与 taskgen 同一口径
            results = await engine.scan(target, self.session, max_paths=max_paths,
                                        authorities=_scan_authorized_hosts(self),
                                        endpoints=_global_scan_endpoints(self))
        else:
            results = await engine.scan(target, self.session,
                                        authorities=_scan_authorized_hosts(self),
                                        endpoints=_global_scan_endpoints(
                                            self, keep_query=_needs_endpoint_query(engine_name),
                                            id_param=(_IDOR_PROBE_PARAM
                                                       if str(engine_name).strip().lower() == "idor"
                                                       else "")))
        # 引擎**成功返回**后才记完成（失败会走下面的 except，不写 checkpoint ⇒ 下轮可重试）
        if _cp is not None:
            try:
                _cp.mark_task_done(engine_name, target, "")
            except Exception:  # noqa: BLE001 - 标记失败绝不能影响扫描
                audit_suppressed()
        # P0-1（2026-10）：饥饿判据提前到入队前算一次，入队门与下方账本共用同一结果。
        # 判据本体是纯函数、无副作用（:2649），调用次数仍为 1 次（账本块复用）。
        _g_starve = ""
        try:
            _g_starve = _evidence_starve_reason(target)
        except Exception:  # noqa: BLE001 - 判据异常绝不影响扫描
            audit_suppressed()
        if results:
            for r in results:
                if self._dedup_key(r) not in self._seen_ut:
                    # S2.1: 全局扫描路径同样标注链信息（端到端实测：多数 finding 来自该路径）
                    if isinstance(r, dict):
                        try:
                            r["chain_info"] = annotate_chain_info(r, target, str(r.get("parameter", "") or "")).get("chain_info")
                        except Exception:  # noqa: BLE001
                            audit_suppressed()
                    self._add_finding(r, engine_name)
                    # P0-1：全局扫描路径的 finding 同样必须进验证队列。
                    # 原实现只 _add_finding 入库就结束 ⇒ 这些 finding 永远没有 ai_verdict
                    # ⇒ 终稿门（phases_verify.py:2700-2701）必判存疑 → pending_review。
                    # 与 _execute_engine_check 的正常路径（:3017-3023）同形。
                    # 饥饿路径不排队：基线是控制面哨兵正文，证据无效力；账本已 record_skipped ⇒ 下轮重扫。
                    if isinstance(r, dict) and not _g_starve:
                        try:
                            self._pending_verify.append(r)
                            self._funnel_bump("queued_for_verify")
                            await self._stream_notify_pending(1)
                            logger.debug(f"   ✅ {engine_name} finding 已入验证队列: {r.get('type')}")
                        except Exception as _qe:  # noqa: BLE001 - 入队失败绝不影响扫描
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
                    # 2026-09-21 命中漏斗（用户："为什么什么有用的结果都没有"）：
                    # 全局引擎**命中了**但被 (url,type) 去重挡下时，原实现**静默跳过** ⇒
                    # 覆盖率账本记着"命中 N 条"、报告里 0 条，中间去向无从解释。
                    # 现在显式记账 + INFO 可见（下一轮就能一眼定位漏斗在哪一段漏水）。
                    self._funnel_bump("dropped", 1, "dedup_seen_ut")
                    logger.info(f"   ♻️ {engine_name} 命中被 (url,type) 去重挡下: {r.get('type')}")
        if not _fallback_used:
            # check 兜底路径已在逐 (url,param) 粒度记过 metric，这里只补 ledger 汇总，避免 calls 双计
            self._record_engine_metric(engine_name, time.monotonic() - start, hit=bool(results))
        if _gc_ledger is not None:
            try:
                # _g_starve 已在入队前算过（P0-1），此处复用，避免重复调用饥饿判据
                if _g_starve and not _fallback_used:
                    # 逐 (url,param) 的 check 兜底路径已在 _execute_engine_check 内按对记账，
                    # 这里只在整批全局扫描时替换 ran ⇒ 避免重复行。
                    _gc_ledger.record_skipped(str(target), engine_name, _g_starve)
                    _mark_be = getattr(self, "_mark_budget_exhausted", None)
                    if _mark_be is not None:
                        try:
                            _mark_be(_g_starve)
                        except Exception:  # noqa: BLE001 - 收尾标志绝不影响扫描
                            pass
                elif not _g_starve:
                    _gc_ledger.record_run(str(target), engine_name,
                                          findings=len(results or []),
                                          duration=round(time.monotonic() - start, 3))
            except Exception:  # noqa: BLE001 - 记账失败绝不影响扫描
                pass
    except Exception as e:  # noqa: BLE001
        self._record_engine_metric(engine_name, time.monotonic() - start, hit=False, error=True)
        # 2026-10-24 账本：整批全局扫描异常（本路径该引擎本轮零产出）。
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
    except Exception:  # noqa: BLE001 - 形态不对一律视为不可用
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
    except Exception:  # noqa: BLE001 - 形态不对一律视为没拿到字节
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
    # 好基线覆盖了「不可用」结论 ⇒ 撤掉负缓存标记（否则 TTL 内还会跳过重取）。
    unusable_map = getattr(self, "_normal_responses_unusable", None)
    if isinstance(unusable_map, dict):
        unusable_map.pop(target, None)


# ============================================================
# D 类『证据饥饿』：控制平面拦下的执行不是 ran（2026-10-19）
# ============================================================
# 事故背景（第六轮 8090 实测）：per-host HTTP 预算 2500 于 16:41:13 耗尽，之后每次
# safe_request 都被 core/utils.py:_http_request 短路成 status=0 + 哨兵正文，而
# _fetch_normal_response 原样把 (0, 哨兵) 当基线交给引擎；引擎的 payload 请求同样被拦，
# 最终仍 record_run(..., findings=0) 落 ran ⇒ coverage 读作『查了、无漏洞』，报告整族
# MISS（/cmdi、/nosql、/ldap 各 26 次 ran/0）。判据只回答『本轮有没有拿到服务端字节』，
# 不参与任何漏洞判定，也不放宽任何检测阈值。
_STARVE_BUDGET = "evidence_starved:budget"
_STARVE_BREAKER = "evidence_starved:breaker"
_STARVE_KILLSWITCH = "evidence_starved:killswitch"
_STARVE_EGRESS = "evidence_starved:egress"
# 只认**主机级/URL 级确定性拦截**——它们对同一 target 的每一次请求都成立。
# 故意不收 [REQUEST-DEDUPLICATED]：去重是『相同请求』的 TTL 跳过，攻击载荷本身互不相同，
# 盲注/时间盲注仍可能命中；把它当饥饿会误杀真实检测（收益抵不上风险）。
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
    except Exception:  # noqa: BLE001 - 记账判据绝不影响扫描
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


# 2026-10-20（子代理 C）：预算耗尽即收尾 —— 把静默 MISS 变成显式未覆盖。
#
# 事故（第六轮 8090 实测）：per-host HTTP 预算 16:41:13 耗尽后，原实现只在**单任务**层面
# record_skipped + return None，调用方照常继续派发 ⇒ 剩余 (engine,url,param) 每个都拿
# (0,哨兵) 基线、照常 record_run(findings=0) ⇒ 整族读作『查了、无漏洞』，而报告里
# confirmation_funnel_summary.failure_reasons.budget_exhausted 恒为 0（完全不可见）。
#
# 判据：全局 per-host 预算耗尽 = 本轮**不可恢复**（预算计数只增不减）⇒ 收尾；
# breaker / killswitch / egress / dedup 都是**瞬时**拦截，下一批请求可能就通了 ⇒ 一律不收尾。
_BUDGET_EXHAUSTED_REASON = "budget_exhausted:per_host_http_budget"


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
    except Exception:  # noqa: BLE001 - 收尾标志绝不影响扫描
        return False


async def _sweep_budget_exhausted_tasks(self) -> int:
    """把队列里**尚未执行**的任务全部记 skipped(budget_exhausted) 并出队。

    幂等：`_budget_swept` 在第一个 await 之前同步置位 ⇒ 多 worker 同时命中只扫一次。
    返回本轮处理条数。
    """
    if getattr(self, "_budget_swept", False):
        return 0
    self._budget_swept = True
    swept = 0
    q = getattr(self, "task_queue", None)
    if q is None:
        return 0
    while True:
        try:
            full = await q.get_next_full()
        except Exception:  # noqa: BLE001 - 队列异常 ⇒ 停止扫描（已记的保留）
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
        try:
            from vulnclaw.core.coverage import get_coverage_ledger as _gcl
            _lg = _gcl(target=target)
            if _lg is not None:
                _lg.record_skipped(target, engine, _BUDGET_EXHAUSTED_REASON)
        except Exception:  # noqa: BLE001 - 记账失败绝不影响收尾
            pass
        # 2026-10-24 阶段2 账本（提前 return 语义修正）：这些任务由 get_next_full 打出过
        # dispatched，却**从未 started**（没进 _lifecycle）；它们是被预算清扫掉的"未执行"，
        # 语义是 skipped，不是 finished/failed。原实现只调 complete_task(success=False)
        # ⇒ 每扫一个就多一条"无 started 的 failed"，I3（started == finished+failed）直接 -1。
        # 保留 complete_task（双事件，任务书口径），用 detail.also_completed 标明配对关系。
        _ledger_skipped(task_id, task, "deadline_exhausted", "budget_sweep",
                        sweep_reason=_BUDGET_EXHAUSTED_REASON)
        try:
            await q.complete_task(task_id, success=False)
        except Exception:  # noqa: BLE001
            pass
        swept += 1
    self._budget_skipped_tasks = int(getattr(self, "_budget_skipped_tasks", 0) or 0) + swept
    if swept:
        logger.warning(
            f"   🧯 [预算耗尽] 剩余 {swept} 个任务已记 skipped(budget_exhausted)"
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
        # 2026-10-18：基线是**证据观测**，必须绕过进程级去重。
        # 原实现不传 no_dedup ⇒ 之前任意一次相同 (method,url,body) 的请求进过
        # http_dedup_should_skip 的 TTL 窗口（HTTP_DEDUP_TTL_S=600）时，本次基线拿到
        # status=0 + "[REQUEST-DEDUPLICATED] 与近期请求完全相同，已跳过"（36 字节）。
        # 该哨兵随后被原样当作 normal_resp 传给所有 diff 类引擎，
        # 造成"响应长度异常变化 100%"的满地误报（实测 standard 轮 53 条里 11 条 cmdi、
        # 6 条 lfi、5 条 ssrf 疑似全部由此而来）。注意 no_dedup 进入
        # scanner._build_cache_key ⇒ 基线请求自动切到独立缓存槽，不会复用被污染的条目。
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
        # 2026-10-20（D2 负缓存）：不可用结论**只留时间戳、绝不存响应体**。同一 target 连续
        # 404 时不再每轮重拉；engines/base.py::has_response_diff 没有非 200 分支，把 404 正文
        # 写进 _normal_responses 会凭空算出 length_diff 制造误报，故此处只写 _unusable[target]。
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
            # 实锤后做最小化数据提取（仅数据库指纹，证明可利用性，不导出业务数据）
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


async def _execute_engine_check(self, task: Dict) -> Optional[Dict]:
    engine_name = task.get("engine")
    target = task.get("target", self.target)
    # K.3：签名前置——任务携带 SignerPool 生成的合法签名 URL 时覆盖裸 target
    # （signer query 由 build_attack_url 合并进每次载荷请求，引擎零改动）
    if task.get("signed_url"):
        target = task["signed_url"]
    param = task.get("param")
    payload_limit = task.get("payload_limit", 5)
    if not engine_name or not param:
        return None
    self._processed_params.add(param)
    # D1.2: 粘滞墓碑——已被剔除的粘滞任务不再占 worker
    if int(settings.sticky_fail_threshold) > 0:
        if not hasattr(self, "_sticky_blacklist"):
            self._sticky_blacklist = set()
        _skey = (engine_name, target, str(param or ""))
        if _skey in self._sticky_blacklist:
            logger.info(f"   ⏭️ [D1] 粘滞剔除命中，跳过: {engine_name}/{param}")
            return None
    # E4: 早停——该参数已确认同类高危/严重漏洞才跳过（按漏洞大类生效），
    # 避免 XSS 确认后把同参数的 SQLi/SSTI/LFI/CMDi 等正交大类一并误杀（漏报根因）。
    if settings.engine_early_stop_on_confirmed and (target, param) in self._confirmed_params:
        _confirmed_cats = self._confirmed_categories.get((target, param), set())
        _eng_cat = vuln_category(engine_name)
        # 2026-10-22 R20 补：'misc' 是"未归类"而不是"一类"。未归类的引擎
        # （R20 实证 idor/jwt/file_upload/struts2_ognl/... 全落 misc）不参与早停，
        # 否则同参数上任意 High/Critical 确认就把所有正交专项一网打尽。
        if _eng_cat == 'misc':
            _eng_cat = None
        if _eng_cat and _eng_cat in _confirmed_cats:
            logger.info(f"   ⏭️ [早停] 同参数已确认同类漏洞({_eng_cat})，跳过 {engine_name} on {param}")
            return None
    # E1: 增量扫描——跳过上次已扫端点/参数
    # P5-1: 续扫模式下（_resume_skip_done）复用同一跳过逻辑，避免重扫已扫 (engine,target,param)
    if settings.incremental_scan or getattr(self, "_resume_skip_done", False):
        _inc_key = (engine_name, target, param)
        if _inc_key in self._incremental_scanned:
            logger.info(f"   ⏭️ [增量] 已扫过: {engine_name} {param}")
            return None
    engine = get_engine_by_name(engine_name)
    if not engine:
        logger.debug(f"   ⚠️ 未知引擎: {engine_name}")
        return None
    # P4-2: 机器事实覆盖账本——V100 直调 engine.check 绕过了 scanner.run_engine，
    # 导致 bundle 引擎（含 coverage_fallback 兜底）长期不落账、coverage 永远 never_ran
    # （实测 8090：兜底引擎已 pick 执行，gaps 仍 66）。此处补同口径记账，异常零传播。
    _ledger = None
    try:
        from vulnclaw.core.coverage import get_coverage_ledger
        _ledger = get_coverage_ledger(target=str(target))
    except Exception:  # noqa: BLE001
        _ledger = None
    # 优化5: 获取正常响应（single-flight）—— 并发任务对同一 target 只发一次 baseline GET。
    # 注意：key 保持完整 URL（含 query），不按 path 归一化，避免基线语义变化引发误报。
    # 2026-09-21（坏基线修复）：加"不可用/过期即重取"。扫描可跑 30 分钟，早期一次限流/WAF 页
    # 会被原实现永久缓存 ⇒ 之后所有 diff 判据全错（实测产出多条误报）。
    _ttl = float(settings.normal_baseline_ttl_s or 300)
    _need_refresh = False
    inflight = None
    async with self._normal_responses_lock:
        normal_resp = self._normal_responses.get(target)
        _ts = float(getattr(self, "_normal_responses_ts", {}).get(target) or 0.0)
        _stale = bool(normal_resp is not None and (time.time() - _ts) > _ttl)
        _bad = bool(normal_resp is not None and _baseline_unusable(normal_resp))
        # 2026-10-20（D2 负缓存）：坏基线原本「只警告、不落任何东西」⇒ 同一个 404 目标被每个
        # 任务重拉一遍（R12：同一 target 366 次 ⚠️ 基线不可用）。这里给「不可用」结论一个短 TTL 标记，
        # 标记**只存时间戳**（见 _fetch_normal_response 内注释），绝不把响应体写进 _normal_responses。
        _unusable_ttl = float(settings.normal_baseline_unusable_ttl_s or 120)
        _u_ts = float(getattr(self, "_normal_responses_unusable", {}).get(target) or 0.0)
        # 只有「压根没有基线」才吃负缓存；已有基线但 stale/坏基线仍要重取。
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
    # 2026-09-19 契约归一（纵深防御）：`_normal_responses` 历史上出现过 dict 写入形态
    # （recon/dag 写 dict、本文件 _fetch_normal_response 写 tuple，且本文件不覆盖已有值），
    # 而引擎按「tuple 或 aiohttp 响应对象」二态兼容 ⇒ dict 会让 9 个引擎直接 TypeError
    # （coverage.json 实测该轮 12/48 引擎失败）、十余个引擎拿到空基线。写完一处兜底。
    if isinstance(normal_resp, dict):
        normal_resp = (
            normal_resp.get("status", 0),
            normal_resp.get("text", "") or "",
            normal_resp.get("headers", {}) or {},
        )
    # D 类收口（2026-10-19）：上一步若判定本轮拿不到服务端字节，跑引擎只会得到 None，
    # 却会被下面记成 ran/0 —— 读起来是『查过、没漏洞』。改为 skipped + 原因（可重试），
    # 不动 _total_engine_calls、不写 checkpoint ⇒ 下一轮预算恢复后照常重跑。
    _starve = _evidence_starve_reason(target, normal_resp)
    if _starve:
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
        # 2026-10-20（子代理 C）：预算耗尽不再只退单任务 ⇒ 置全局收尾标志，
        # 由派发循环在下一轮 break 并 sweep 剩余任务（其它哨兵瞬时，不收尾）。
        _mark_be = getattr(self, "_mark_budget_exhausted", None)
        if _mark_be is not None:
            try:
                _mark_be(_starve)
            except Exception:  # noqa: BLE001 - 收尾标志绝不影响扫描
                pass
        return None
    parsed_query = target.split('?')[1] if '?' in target else ''
    current_model = await self._get_next_model()
    provider_key = self._model_to_provider.get(current_model)
    _t0 = time.monotonic()
    # 2026-10-20 修（SQLi 召回损失）：外层 bundle 对每个引擎套 engine_task_timeout_s
    # （默认 90s）的 asyncio.wait_for（见 _run_one），超时即 return None ⇒ 该引擎本轮
    # **已确认的 finding 全部丢弃**，且不写 coverage。此前这里又硬编码 timeout=120，
    # 而 120 > 90 ⇒ 这层永不触发、纯属死代码，引擎拿不到任何预算信息，只能被整轮砍掉。
    # 改法：把墙钟 deadline 灌进 kwargs，让引擎自己按阶段提前收口并返回已确认结果；
    # 这里的 wait_for 退化为**兜底**（引擎完全无视 deadline 卡死时才生效），留 5s 余量。
    # 2026-11-08（D1 修复）：引擎自身预算此前**恒为 90s**（不读 bundle 外层）
    # ⇒ 内层 wait_for 恒 84.5s，而 bundle 实际给 slow 引擎（如 sqli 实测 avg 71s）
    # 的额度是 270/230s ⇒ 引擎被外层 L4 取消时**已经跑出的结果一并丢弃**。
    # 修法：存在 bundle 外层时，引擎预算 = bundle_inner_budget_s([engine]) 压进外层
    # （唯一公式，仍经 clamp_bundle_inner_budget），并预留兜底宽限；
    # 无外层（直接调 engine_check）保持 90s 既有口径。
    _base_budget = float(settings.engine_task_timeout_s or 90)
    _engine_budget = _base_budget
    _bundle_outer = task.get("_bundle_outer_timeout_s")
    if _bundle_outer is not None:
        _engine_budget = engine_inner_budget_s(
            engine_name, base_s=_base_budget, outer_s=_bundle_outer)
    # bundle 内层剩余时间（含等锁消耗）：引擎预算不得越过它，否则引擎兜底
    # wait_for 会顶穿 bundle 的内层 wait_for。
    _inner_abs = task.get("_bundle_inner_deadline_ts")
    if _inner_abs is not None:
        try:
            _remaining = float(_inner_abs) - time.monotonic()
        except (TypeError, ValueError):
            _remaining = None
        if _remaining is not None:
            _cap = max(1.0, _remaining - _ENGINE_FALLBACK_GRACE_S)
            _engine_budget = max(1.0, min(_engine_budget, _cap))
    # 2026-10-21 修（R19 实测 bundle 子超时 9 次 ⇒ 已确认 finding 整份丢失）：
    # 内层引擎 deadline 必须显著小于外层 wait_for，否则外层先到点取消协程。
    # 旧实现：内层 deadline = 预算-3s(87s)，内层 wait_for = 剩余+5s(92s)，而外层
    # _run_one 的 wait_for = _per_engine(90s) ⇒ 内层上限(92s) > 外层(90s) ⇒
    # 引擎永远没有收口余量；注释写的『留 5s 余量』与代码方向相反。
    # 现：内层 deadline = 预算-15%(76.5s)，引擎按 deadline 自行收口并返回部分结果；
    #     内层 wait_for = 剩余+8s(84.5s) 仍 < 外层(90s) ⇒ 结果先于取消返回。
    _kill_margin = max(4.0, min(20.0, _engine_budget * 0.15))
    #: 引擎兜底 wait_for 的**真实**上限（用于日志/账本口径，不再单独写一份数字）：
    #: = deadline 剩余 + grace，与上面 wait_for 的表达式逐字同源。
    _engine_timeout_cap = max(1.0, max(1.0, _engine_budget - _kill_margin)) + _ENGINE_FALLBACK_GRACE_S
    # 共享单例 engine：max_payloads 被本调用改写 ⇒ 必须在 finally 恢复原值，否则同一
    # 引擎被多参数/多目标并发调度时会互相串改 payload 上限（并发串改风险）。
    _orig_max_payloads = None
    try:
        if hasattr(engine, 'max_payloads'):
            _orig_max_payloads = engine.max_payloads
            engine.max_payloads = payload_limit
        # deadline 统一口径：编排器墙钟预算 - 3s 收口余量，留给返回后的记账/后处理
        kwargs = {"deadline": time.monotonic() + max(1.0, _engine_budget - _kill_margin)}
        if engine_name in ("cmdi", "ssrf") and self._collaborator_domain:
            kwargs["interactsh_domain"] = self._collaborator_domain
        if engine_name in ("state_chain", "stored_tracker"):  # R18: stored_tracker 同样消费端点清单
            # 二次/存储型触发需要已知消费端点列表；recon 未发现端点时引擎自行跳过该分支
            kwargs["endpoints"] = _global_scan_endpoints(self)
        if settings.incremental_scan or getattr(self, "_resume_skip_done", False):
            self._incremental_scanned.add((engine_name, target, param))
            # ⚠️ 2026-10-08 修缺陷 A（High）：`mark_task_done` 原在此处（**await 之前**）调用。
            #   本路径外面套着 `asyncio.wait_for(..., timeout=120)` ⇒ **超时是必然场景**，
            #   不是异常场景 ⇒ 超时抛 TimeoutError 时任务**已被标为完成** ⇒ 永不重试。
            #   ⇒ 只保留本轮去重（`_incremental_scanned`），记完成移到 await 成功之后。
            _cp2 = getattr(self, "_checkpoint", None)
        else:
            _cp2 = None
        result = await asyncio.wait_for(
            engine.check(
                url=target,
                param=param,
                normal_resp=normal_resp,
                parsed_query=parsed_query,
                session=self.session,
                **kwargs
            ),
            # 兜底上限 = deadline + _ENGINE_FALLBACK_GRACE_S（与 bundle 内层预留同一个常量，
            # 不得在此再写第二份数字：两处必须恒等，否则引擎兜底会顶穿 bundle 内层 wait_for
            # —— 表现与 _BUNDLE_OUTER_MARGIN_S 记录的"内层永不可达"事故逐字相同）。
            timeout=max(1.0, kwargs["deadline"] - time.monotonic()) + _ENGINE_FALLBACK_GRACE_S
        )
        # 引擎**成功返回**后才记完成（超时/异常走下面 except，不写 checkpoint ⇒ 下轮可重试）
        if _cp2 is not None:
            try:
                _cp2.mark_task_done(engine_name, target, param)
            except Exception:  # noqa: BLE001 - 标记失败绝不能影响扫描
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
            # 见 docs/records/incidents/2026-09-16-param-finding-missing-engine.md —— 本路径不经过 _add_finding（result 直接进 _pending_verify）⇒ 原先从不携带 engine 字段，实测 8090 报告 45/105 无归属。此处统一补齐；setdefault 幂等，不覆盖引擎自报值。
            result.setdefault("engine", engine_name)
            # 自动成长-读取端（2026-09-15）：账本强误报指纹过滤（默认关零影响）。
            # 命中 (vuln_type, 归一化参数) 强误报签名 -> 不进待验证队列，不计命中。
            # 注：此时 result 尚无 parameter 字段（下方排队才补），
            # 直接以任务参数为准补一个快照字段供抑制匹配，不改动原始 result 结构。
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
            # S3: SQLi 类检出 → sqlmap 轻量确认（POC 级，不提取数据），升级为实锤
            # 关键：确认失败/异常绝不影响引擎原始检出，避免丢 finding
            try:
                # 2026-09-17：把 recon 推断的库类型带进去（原先完全不传指纹）。
                _dbms = _dbms_from_tech(
                    (getattr(self, "_recon_brief", {}) or {}).get("tech_stack", [])
                )
                await _maybe_sqlmap_confirm(result, target, param, dbms=_dbms)
            except Exception as _ce:  # noqa: BLE001
                logger.debug("   [SQLMap] 确认异常（忽略，保留引擎判定）: %s", _ce)
            # S2.1: 结构化链信息标注（HTTP状态/可控点/回显特征/可链性），供跨引擎攻击链路由消费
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
            # 修复：不再直接添加 direct_finding，统一进入待验证队列
            direct_finding = self.local_filter.quick_rule_check(param, result.get("evidence", ""), target)
            if direct_finding:
                # 灏嗚鍒欏彂鐜颁綔涓烘櫘閫氱枒浼兼紡娲炲姞鍏ュ緟楠岃瘉鍒楄〃
                direct_finding['parameter'] = param
                direct_finding['url'] = target
                direct_finding['source'] = 'local_filter'
                self._pending_verify.append(direct_finding)
                # 2026-10-20（子代理 C）：漏账修复——原先只有下面 engine result 那处 bump，
                # 本处直接入队不 bump ⇒ orchestrator._gap = hits - published - queued 恒为
                # 负数，「有命中没进验证」的告警永不触发。
                self._funnel_bump("queued_for_verify")
                try:
                    await self._stream_notify_pending(1)
                except Exception as _se:  # noqa: BLE001
                    logger.debug("   [StreamVerify] notify direct_finding 失败（不影响 finding）: %s", _se)
                logger.info(f"   Rule finding queued for verification: {direct_finding.get('type')} (param: {param})")
                # 仍然将引擎结果也加入待验证（避免漏掉）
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
        await self.rate_limiter.record_failure(current_model, 408, "Timeout")
        if provider_key:
            await self.balancer.record_result(provider_key, success=False, status_code=408)
        # 2026-09-21：文案原写 60s，但当时上面 `asyncio.wait_for(..., timeout=120)` 实际是
        # 120s（误导排查，实测 security_headers/info_leak 各 ~120s 即止）；同时计入命中漏斗——
        # 超时是"引擎命中被丢"的主要来源之一。
        # 2026-10-20：内层硬编码 120 已改成「引擎预算 + 5s 兜底」，这里按实际预算上报。
        self._funnel_bump("dropped", 1, "engine_timeout")
        logger.warning(f"   ⏭️ 引擎检查超时({_engine_timeout_cap:.0f}s): {engine_name} {param}")
        # 统一台账：超时=**没测完**，不是"没问题"。复核 AI 可据此单独重跑该引擎+参数。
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
        # 2026-10-24 账本：单引擎超时此前只留 warning/指标，账本查无此事（被吞的"没测完"）。
        ledger_emit("skipped", task_id=_tid(task), engine=engine_name,
                    target=str(target), param=param, source="phases_executor",
                    detail={"reason": "engine_timeout", "kind": "engine_check",
                            "budget_s": round(_engine_timeout_cap, 1)})
        return None
    except Exception as e:  # noqa: BLE001
        error_str = str(e)
        # 2026-09-19 归因修复：引擎自身异常（契约不符导致的 TypeError/KeyError 等）
        # 不再冒充"LLM 供应商 500"去打折模型 QPS / 累加模型失败计数。
        if _looks_like_provider_error(e):
            await self.rate_limiter.record_failure(current_model, 500, error_str)
            await self._record_model_result(current_model, False, error_str)
            if provider_key:
                await self.balancer.record_result(provider_key, success=False, status_code=500)
            logger.warning(f"   ❌ 执行失败（归因: LLM 供应商）: {engine_name}/{param} - {e}")
        else:
            # 引擎自身代码 bug：只记引擎指标 + coverage ledger，LLM 侧零影响。
            # 用 warning 而非 debug —— 这类异常此前在默认日志级别下完全隐身。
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
        # 2026-10-24 账本：引擎自身异常在此被吞成 None（上层只见"任务无结果"），账本补记。
        ledger_emit("failed", task_id=_tid(task), engine=engine_name,
                    target=str(target), param=param, source="phases_executor",
                    detail={"kind": "engine_check", "error": error_str[:200]})
        return None
    finally:
        # 恢复共享单例 engine.max_payloads（并发串改风险的修复点，见 try 内注释）
        if _orig_max_payloads is not None:
            try:
                engine.max_payloads = _orig_max_payloads
            except Exception:  # noqa: BLE001
                pass
__all__ = ['_cache_normal_response', '_ai_reshuffle_engines', '_run_business_logic_scan', '_execute_batch', '_run_api_version_scan', '_run_smuggling_scan', '_run_http2_ws_scan', '_run_cache_poison_scan', '_execute_with_limiting', '_run_one_task', '_execute_task', '_safe_parse_bundle_json', '_execute_engine_bundle', '_execute_artifact_scan', '_execute_global_scan', '_execute_engine_check', '_run_react_deep_dive', '_collect_react_candidates', '_react_fallback_params', '_merge_react_findings', '_run_chain_router', '_chain_ssrf_reach', '_chain_ssrf', '_chain_upload', '_chain_identity_binding', '_generate_clues_for_dive', '_persist_scan_memory', '_run_multi_agent_dive', '_resolve_agent_conflicts', '_sticky_mark_failed', '_mark_budget_exhausted', '_sweep_budget_exhausted_tasks']
