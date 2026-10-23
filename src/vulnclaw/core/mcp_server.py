# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT (sub-license of the VULNCLAW AGPL-3.0 project)
# Copyright (c) 2026 VULNCLAW Authors
# core/mcp_server.py: MCP protocol interface adapter — MIT, to allow any AI Agent
# platform (ZCode / Trae / Cursor / ChatGPT) to freely integrate this module
# without triggering AGPL copyleft on their own code. Rest of VULNCLAW = AGPL.

# core/mcp_server.py
"""
MCP (Model Context Protocol) 服务端适配器

实现 MCP 协议（JSON-RPC 2.0 over stdio），让外部工具（VS Code、Cursor）能调用扫描器核心能力。
通过事件队列（asyncio.Queue）与 scan_main.py / orchestrator.py 解耦通信。

协议参考：https://spec.modelcontextprotocol.io/
传输：stdio（stdin/stdout）
"""

import asyncio
import contextlib
import hmac
import ipaddress
import json
import secrets
import sys
import time
import traceback
import uuid
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from aiohttp import web

from vulnclaw.config.settings import settings
from vulnclaw.core.logger import audit_suppressed, logger

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "vulnclaw-mcp-server"
SERVER_VERSION = "0.1.0"


async def _run_quietly(coro):
    """执行期间把 stdout 重定向到 stderr。

    MCP 用 stdout 传输 JSON-RPC，被调度的子流程（尤其是代码审计的 print 进度）
    若往 stdout 输出会破坏协议帧，必须整体隔离到 stderr。
    """
    with contextlib.redirect_stdout(sys.stderr):
        return await coro


def _intel_host_of(target: str) -> str:
    """取 target 的主机部分（剥掉 ``host:port`` 的端口；IPv6 字面量不动）。"""
    host = (target or "").strip()
    if host.count(":") == 1 and not host.startswith("["):
        host = host.split(":", 1)[0]
    return host


def _is_ip_literal(host: str) -> bool:
    """host 是否已是 IP 字面量（``resolve_ip`` 判定逻辑的同步版）。

    只有域名型 target 才该走 FOFA：``domain_query`` 生成的是 ``domain="..."``，
    把 IP 塞进去是错误查询语法，只会得到空结果（那不是"查了没收录"）。
    """
    if not host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _coverage_block(target: str = "") -> dict:
    """取本次进程的覆盖证据，作为 MCP 工具返回里的"这次到底跑没跑"小节。

    2026-10-12 补 P1：MCP 侧 `scan.findings` / `scan.api_audit` /
    `scan.deep_remote` 三个通道的 `status` 恒为 `success`（或压根没有缺口概念），
    而 `total_findings` / `findings_count` 为 0 时，下游 agent 无法区分
    「扫过了、没发现问题」与「引擎根本没跑 / 被 danger_guard 拦下 / 失败了」。
    外部 agent 最容易被这个骗到——它会把"根本没扫成"读成"扫过了、目标没问题"，
    然后据此给用户一份**假保证**。这与 `core/report_generator.py` 三处无条件
    「✅ 未发现安全漏洞」是同一族缺陷在 MCP 侧的形态。

    为什么用 `coverage_verdict()` 而不是自己数：
    - 它是**只读零副作用**的（`core/coverage.py:193` 明确说明与 `snapshot()`
      的差别：后者会**改写** `scan_complete`，出报告这个动作绝不能篡改扫描完整性标记）；
    - 账本尚未创建时返回 `None`，语义是"本次进程从未记账 = 没有证据"——
      而不是"查过了、干净"（`get_coverage_ledger()` 会惰性创建账本，
      若 MCP 工具为了取证据而创建它，本工具就凭空造出了"证据"）。

    **绝不因为取覆盖证据而让工具失败**：任何异常都落到 `unknown` + hint，
    保持工具原有行为（该报错仍报错、该返回仍返回），只多带一个缺口小节。

    `target` 只用于让 hint 能点名"这些账本属于哪个目标"，
    **不做按目标过滤**：账本本身是**进程级单例**且 `target` 只在创建时记一次
    （`core/coverage.py:293` 的 `get_coverage_ledger` 注释说明"第一次带 target
    之后传什么都忽略"），所以跨目标的账本合并是 API 现状而非本工具的错。
    为免误导，hint 里会明写账本是否只有一个 target、是否就是本次 target。
    """
    out: dict = {
        "available": False,
        "complete": False,
        "rows": 0,
        "engines_ran": [],
        "failed": [],
        "blocked": [],
        "clean_claim_allowed": False,
        "status": "unknown",
        "hint": "",
        "ledger_target": None,
        "targets": [],
        "target_matches_request": None,
    }
    try:
        from vulnclaw.core.coverage import _LEDGER as _existing_ledger
        from vulnclaw.core.coverage import coverage_verdict

        verdict = coverage_verdict()
        # ⚠️ 这里**只能**读模块级 `_LEDGER`，绝不能调 `get_coverage_ledger()`：
        # 后者在账本不存在时会**惰性新建**一个空账本（`core/coverage.py:296-297`），
        # 于是"本次进程从未记账（None = 无证据）"被悄悄改写成
        # "账本存在但 0 行（available=False）"——查询动作本身篡改了证据状态，
        # 正是本函数要防的那类缺陷。（实测：首版就是在这里翻了车。）
        out["ledger_target"] = (
            (getattr(_existing_ledger, "target", "") or None)
            if _existing_ledger is not None else None
        )
    except Exception as exc:  # noqa: BLE001 - 取证据失败绝不能让工具失败
        out["hint"] = f"覆盖账本不可用（{type(exc).__name__}: {exc}）；无法判定本次是否真的跑过"
        return out

    if verdict is None:
        out["hint"] = (
            "未获得覆盖证据（本次进程没有任何引擎记账）；"
            "findings=0 不能当作「目标没问题」"
        )
        return out

    out["available"] = bool(verdict.get("available"))
    out["complete"] = bool(verdict.get("complete"))
    out["rows"] = int(verdict.get("rows") or 0)
    out["engines_ran"] = list(verdict.get("engines_ran") or [])
    out["failed"] = list(verdict.get("failed") or [])
    out["blocked"] = list(verdict.get("blocked") or [])
    out["clean_claim_allowed"] = bool(verdict.get("clean_claim_allowed"))
    out["targets"] = list(verdict.get("assets") or [])

    t = (target or "").strip()
    if t and out["ledger_target"]:
        out["target_matches_request"] = (out["ledger_target"] == t)
    elif t:
        out["target_matches_request"] = None  # 账本未标 target ⇒ 无法比对，不猜

    gaps = []
    if out["failed"]:
        gaps.append(f"失败引擎 {out['failed']}")
    if out["blocked"]:
        gaps.append(f"被授权/门禁拦下的引擎 {out['blocked']}")
    if not out["complete"]:
        gaps.append("扫描未标记为完整（仍有引擎未跑完或闸门未置位）")
    if not out["available"]:
        gaps.append("账本无任何记录")

    if not out["available"] or not out["complete"] or out["failed"] or out["blocked"]:
        out["status"] = "partial"
        out["hint"] = "本次存在未完成/失败/被拦下的部分，结果不完整：" + "；".join(gaps) + \
            "。findings=0 不能读作「目标没问题」"
    else:
        out["status"] = "success"
        out["hint"] = f"覆盖账本完整：已跑 {out['rows']} 行、引擎 {out['engines_ran']}"

    if out["target_matches_request"] is False:
        out["hint"] += (
            f"；⚠️ 账本记录的 target 是 {out['ledger_target']!r}，与本次请求的 {t!r} 不一致"
            "⇒ 下述缺口未必属于本次扫描，仅供参考"
        )
    return out


class MCPInvalidParams(ValueError):
    """入参校验失败（JSON-RPC -32602）。

    2026-10-03 修 P1-4：外部 AI 客户端把"你参数错了"当成"平台内部故障"，
    会去重试/换模型/报 bug。JSON-RPC 2.0 早已为这种情况定义了 -32602。
    继承 ValueError 是为了让既有的 `except ValueError` 容错分支零改动继续兜住；
    **真内部异常一律抛 RuntimeError**，好让两者在 handle_request 里分得开。
    """


# ===== 目标 URL 归一化（2026-10-03 修 P0-5）=====
# 旧实现一律 `if not startswith(("http://","https://")): target = "https://" + target`，
# 于是 `ftp://internal.corp/` 被拼成 `https://ftp://internal.corp/`（实测）——scheme 形同虚设；
# 而 ALLOWED_SCOPE / EGRESS_ALLOWLIST / SSRF_GUARD 默认全关或为空 ⇒ 没有任何兜底。
# MCP 是不可信输入面 ⇒ 显式拒绝，不猜也不拼。
_ALLOWED_TARGET_SCHEMES = ("http", "https")
_OPAQUE_URL_PREFIXES = ("javascript:", "data:", "file:", "gopher:", "dict:", "about:", "blob:")


def _normalize_target_url(raw, param: str = "target") -> str:
    """归一化目标 URL；scheme 非 http/https 一律 fail-closed 拒绝。"""
    value = str(raw or "").strip()
    if not value:
        raise MCPInvalidParams(f"{param} 参数不能为空")
    if "://" in value:
        scheme = value.split("://", 1)[0].strip().lower()
        if scheme not in _ALLOWED_TARGET_SCHEMES:
            raise MCPInvalidParams(
                f"{param} 只支持 http/https，收到 {scheme}://"
                f"（不猜测也不拼接 scheme；请显式给出 http/https 目标）"
            )
        return value
    lowered = value.lower()
    for opaque in _OPAQUE_URL_PREFIXES:
        if lowered.startswith(opaque):
            raise MCPInvalidParams(f"{param} 不接受 {opaque} 形式的地址")
    return "https://" + value


def _assert_target_in_scope(url: str, param: str = "target") -> None:
    """D2 域约束（fail-closed）：与 taskgen 的 `_engine_task_target_allowed` 同一口径。

    2026-10-03 修 P0-5：`engine.run` 直调 `core.scanner.run_engine`，**不经 taskgen**，
    因此 `phases_executor._engine_task_target_allowed`（默认
    `ENGINE_TARGET_SCOPE_ENFORCE=true`）对它完全不生效 —— MCP 成了绕过 D2 的后门。
    独立调用没有"主扫描目标"可依附，故收敛为 `ALLOWED_SCOPE` 白名单口径
    （`parse_scope()` 为空 = 未启用 = 不限制，与 taskgen / HTTP 层同一语义）；
    白名单非空时越界即拒、绝不发请求；解析或校验异常一律 fail-closed。
    """
    if not settings.engine_target_scope_enforce:
        return

    from vulnclaw.core.http_client import parse_scope, url_in_scope

    try:
        entries = parse_scope()
    except Exception as exc:  # noqa: BLE001 - 安全边界：异常必须 fail-closed
        raise MCPInvalidParams(f"scope 白名单解析异常，已 fail-closed 拒绝: {exc}") from exc
    if not entries:
        return
    try:
        in_scope = bool(url_in_scope(url, entries))
    except Exception as exc:  # noqa: BLE001 - 安全边界：异常必须 fail-closed
        raise MCPInvalidParams(f"scope 白名单校验异常，已 fail-closed 拒绝: {exc}") from exc
    if not in_scope:
        raise MCPInvalidParams(
            f"{param}={url} 不在授权域（ALLOWED_SCOPE={entries}）；"
            f"越界目标一律拒绝，不会发出任何请求"
        )


# ============================================================
# 2026-10-16：http.probe / hypothesis.create（外部 agent 原语）
#   默认配置下行为：http.probe 关闭（HTTP_PROBE_ENABLED 默认 False，未启用时只回
#   结构化说明）、hypothesis.create 开启（MCP_HYPOTHESIS_ENABLED 默认 True）。
#   既有 19 个工具零改动。
# ============================================================

#: http.probe 响应体截断上限（防止把超大响应塞进 agent 上下文）
_HTTP_PROBE_BODY_LIMIT = 16 * 1024
#: http.probe 允许的 HTTP 方法
_HTTP_PROBE_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
#: agent 漏洞假设台账文件名（与 policy_ledger.jsonl 同目录）
AGENT_HYPOTHESES_NAME = "agent_hypotheses.jsonl"
#: hypothesis payload / rationale 截断上限（截断不拒绝）
_HYPOTHESIS_TEXT_LIMIT = 2000


def _probe_ledger(url: str, verdict: str, reason: str) -> None:
    """http.probe 每次调用落 policy_ledger（kind="danger"，mode="http_probe"）。

    kind 选型说明：KINDS 里 scope/egress/ssrf/budget/kill 各闸门已自行落账（各有专属
    语义），http.probe 是"原语放行/拦截"判定，语义与 danger_guard 的 danger 最贴；
    **不新增 kind**（KINDS 清单不在本改动范围）。
    契约与既有 _ledger_* 一致：惰性 import + 吞掉一切异常（记录失败绝不影响判定）。
    """
    try:
        from vulnclaw.core.policy_ledger import record_decision

        record_decision(
            kind="danger",
            subject=str(url)[:200],
            verdict=str(verdict),
            reason=str(reason)[:200],
            mode="http_probe",
        )
    except Exception:  # noqa: BLE001 - 记录失败绝不影响判定（治理层红线）
        pass


def _agent_hypotheses_path():
    """agent 漏洞假设台账路径（与 policy_ledger.jsonl 同目录 `<RUNTIME_DIR>/audit/`）。"""
    from vulnclaw.core.policy_ledger import LEDGER_DIR

    return LEDGER_DIR / AGENT_HYPOTHESES_NAME


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class ScanJob:
    scan_id: str
    target: str
    status: ScanStatus = ScanStatus.PENDING
    progress: int = 0
    total_urls: int = 0
    scanned_urls: int = 0
    findings: list = field(default_factory=list)
    error: str = ""
    created_at: float = 0.0
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    _task: Optional[asyncio.Task] = field(default=None, repr=False)


# ===== 事件总线 / 任务表容量护栏（2026-10-03 修 P1-6）=====
MAX_TRACKED_JOBS = 512          # 任务表上限；超出先淘汰终态、再淘汰最旧
JOB_TTL_SECONDS = 24 * 3600     # 任务表保留时长（秒）
_DROP_WARN_EVERY = 50           # 事件丢弃告警节流，避免刷屏


class ScanEventBus:
    """事件总线：MCP Server 与 Scan Worker 之间的解耦通信层。

    使用 asyncio.Queue 实现生产者-消费者模式：
    - MCP Server 发布 scan.start 事件
    - Scan Worker 消费事件并执行扫描
    - Worker 通过 update_scan_state 回调更新状态

    2026-10-03 修 P1-6（背压挂死）：`publish` 原为 `await queue.put()`，
    队列满（maxsize=256）后**第 258 个 scan.start 永久挂死** —— 调用方既拿不到
    响应也拿不到错误，客户端只能等到超时。现在 `publish` **永不阻塞**：
    满则丢最旧一条（保留更新的扫描意图）并计数 + warning；
    `_jobs` 另加上限与 TTL，避免长跑进程被历史任务吃光内存。
    """

    def __init__(
        self,
        maxsize: int = 256,
        max_jobs: int = MAX_TRACKED_JOBS,
        job_ttl_s: float = JOB_TTL_SECONDS,
    ):
        self._queue: asyncio.Queue[dict] = asyncio.Queue(maxsize=maxsize)
        self._jobs: dict[str, ScanJob] = {}
        self._lock = asyncio.Lock()
        self.maxsize = max(1, int(maxsize))
        self.max_jobs = max(1, int(max_jobs))
        self.job_ttl_s = float(job_ttl_s)
        self.dropped_events = 0
        self.evicted_jobs = 0

    async def publish(self, event: dict) -> None:
        """发布事件。**永不阻塞调用方**；队列满则丢最旧 + 计数 + 告警。

        丢最旧而不是丢最新：`scan.start` 是排队执行的工作请求，Worker 按序消费，
        丢掉最旧的一条好过丢掉刚提交的那次请求（新事件才是调用方刚表达的意图）。
        真被丢弃的事件由 `stats()["dropped_events"]` 与日志如实暴露，
        绝不静默 —— 调用方可在 `scan.start` 前用 `is_saturated()` fail-fast。
        """
        try:
            self._queue.put_nowait(event)
            return
        except asyncio.QueueFull:
            self.dropped_events += 1
            try:
                self._queue.get_nowait()      # 丢最旧，保留更新的扫描意图
                self._queue.put_nowait(event)
            except (asyncio.QueueEmpty, asyncio.QueueFull):
                logger.error("[MCP] 事件队列丢弃最旧后仍无法写入，事件彻底丢失")
        if self.dropped_events == 1 or self.dropped_events % _DROP_WARN_EVERY == 0:
            logger.warning(
                f"[MCP] 事件队列已满（maxsize={self.maxsize}），已丢弃最旧事件；"
                f"累计丢弃 {self.dropped_events} 条。被丢弃的 scan.start 不会执行，"
                f"请稍后重试或先用 scan.status 确认已有任务进度。"
            )

    def is_saturated(self) -> bool:
        """队列是否已满（供调用方在发布前 fail-fast，而不是靠丢事件）。"""
        return self._queue.full()

    def stats(self) -> dict:
        """诊断读数（供扫描状态查询/外部 agent 判断积压与丢弃）。"""
        return {
            "queued": self._queue.qsize(),
            "queue_maxsize": self.maxsize,
            "saturated": self._queue.full(),
            "dropped_events": self.dropped_events,
            "jobs": len(self._jobs),
            "max_jobs": self.max_jobs,
            "evicted_jobs": self.evicted_jobs,
        }

    async def consume(self) -> dict:
        return await self._queue.get()

    async def register_job(self, job: ScanJob) -> None:
        async with self._lock:
            self._prune_jobs_locked()
            self._jobs[job.scan_id] = job
            self._evict_jobs_locked()

    def _prune_jobs_locked(self) -> None:
        """清掉过期任务（须在持锁下调用）。"""
        if self.job_ttl_s <= 0:
            return
        now = time.time()
        expired = [
            sid for sid, j in self._jobs.items()
            if now - float(j.created_at or now) > self.job_ttl_s
        ]
        for sid in expired:
            self._jobs.pop(sid, None)

    def _evict_jobs_locked(self) -> None:
        """超过上限时先淘汰已终态任务，其次淘汰最旧的（须在持锁下调用）。"""
        overflow = len(self._jobs) - self.max_jobs
        if overflow <= 0:
            return
        finished = sorted(
            (j for j in self._jobs.values()
             if j.status in (ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED)),
            key=lambda j: j.completed_at or j.created_at or 0.0,
        )
        victims = finished[:overflow]
        if len(victims) < overflow:
            # 2026-10-03：原式把**RUNNING** 任务也按created_at 淘汰 —— 正在跑的
            # 扫描被踢出表后，`update_job` 找不到它就静默 return（无日志），于是
            # 状态永远停在 running、`scan.stop` 报"任务不存在"无法取消、findings
            # 永不落盘。**绝不淘汰正在执行的任务**。
            evicted_ids = {j.scan_id for j in victims}
            pending = sorted(
                (j for j in self._jobs.values()
                 if j.scan_id not in evicted_ids and j.status != ScanStatus.RUNNING),
                key=lambda j: j.created_at or 0.0,
            )
            victims = victims + pending[: overflow - len(victims)]
        for j in victims:
            self._jobs.pop(j.scan_id, None)
        self.evicted_jobs += len(victims)
        logger.warning(
            f"[MCP] 任务表超上限（max_jobs={self.max_jobs}），已淘汰 {len(victims)} 个历史任务"
            f"（累计 {self.evicted_jobs}）；被淘汰的 scan_id 将无法再查询"
        )

    async def get_job(self, scan_id: str) -> Optional[ScanJob]:
        async with self._lock:
            return self._jobs.get(scan_id)

    async def update_job(self, scan_id: str, _guard_cancel: bool = False, **kwargs) -> bool:
        """更新任务字段。返回是否真的更新了。

        `_guard_cancel=True` 时（worker 启动扫描前调用）：若任务已被置为
        `CANCELLED`，则**拒绝**回写状态并返回 False。2026-10-03 修：worker 此前
        在 `get_shared_session`（含 await）之后无条件回写 RUNNING，会覆盖
        `scan.stop` 刚写入的 CANCELLED ⇒ 停止指令丢失、扫描继续跑完全程。
        """
        async with self._lock:
            job = self._jobs.get(scan_id)
            if job is None:
                return False
            if _guard_cancel and job.status == ScanStatus.CANCELLED:
                return False
            for key, value in kwargs.items():
                if hasattr(job, key):
                    setattr(job, key, value)
            return True

    async def list_jobs(self) -> list[ScanJob]:
        async with self._lock:
            return list(self._jobs.values())


_event_bus: Optional[ScanEventBus] = None


def get_event_bus() -> ScanEventBus:
    global _event_bus
    if _event_bus is None:
        _event_bus = ScanEventBus()
    return _event_bus


class MCPJsonRpcHandler:
    """MCP JSON-RPC 2.0 协议处理器。

    处理 MCP 协议生命周期：
    - initialize → 握手
    - tools/list → 列出可用工具
    - tools/call → 调用工具
    """

    def __init__(self, event_bus: ScanEventBus):
        self._event_bus = event_bus
        self._initialized = False
        self._client_capabilities: dict = {}
        self._tools: dict[str, dict] = {}
        self._register_tools()

    def _register_tools(self) -> None:
        # annotations 遵循 MCP 2025-06-18 规范，告知客户端工具危险性
        self._tools = {
            "scan.start": {
                "name": "scan.start",
                "description": "启动一个新的安全扫描任务，对目标 URL 进行全面的漏洞检测",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": {
                            "type": "string",
                            "description": "目标 URL（如 https://example.com）",
                        },
                        "max_tasks": {
                            "type": "integer",
                            "description": "最大并发任务数（可选，默认自动探测）",
                        },
                        "initial_qps": {
                            "type": "integer",
                            "description": "初始 QPS 限制（可选，默认自动探测）",
                        },
                    },
                    "required": ["target"],
                },
                "annotations": {
                    "readOnlyHint": False,
                    "destructiveHint": True,
                    "idempotentHint": False,
                    "openWorldHint": False,
                },
            },
            "scan.status": {
                "name": "scan.status",
                "description": "查询指定扫描任务的进度和状态",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "scan_id": {
                            "type": "string",
                            "description": "扫描任务 ID",
                        },
                    },
                    "required": ["scan_id"],
                },
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
            },
            "scan.findings": {
                "name": "scan.findings",
                "description": "获取指定扫描任务已发现的漏洞列表",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "scan_id": {
                            "type": "string",
                            "description": "扫描任务 ID",
                        },
                    },
                    "required": ["scan_id"],
                },
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
            },
            "scan.stop": {
                "name": "scan.stop",
                "description": "停止/取消一个正在运行的扫描任务。已结束的扫描任务将被忽略",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "scan_id": {
                            "type": "string",
                            "description": "要停止的扫描任务 ID",
                        },
                    },
                    "required": ["scan_id"],
                },
                "annotations": {
                    "readOnlyHint": False,
                    "destructiveHint": True,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
            },
            "scan.api_audit": {
                "name": "scan.api_audit",
                "description": "执行 API 深度安全审计（GraphQL DoS、速率限制绕过、JWT 重放）",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": {
                            "type": "string",
                            "description": "目标 URL",
                        },
                        "jwt_token": {
                            "type": "string",
                            "description": "可选的 JWT Token",
                        },
                    },
                    "required": ["target"],
                },
                "annotations": {
                    "readOnlyHint": False,
                    "destructiveHint": True,
                    "idempotentHint": False,
                    "openWorldHint": False,
                },
            },
            "scan.danger_guard_status": {
                "name": "scan.danger_guard_status",
                "description": "查询危险操作权限门卫的当前模式、注册的危险操作清单与最近审批记录",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                },
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
            },
            "browser.explore": {
                "name": "browser.explore",
                "description": "启动 AI 浏览器代理自主探索目标站点，自动点击/填表/翻页，返回发现的 API 端点与操作轨迹（需已安装 playwright 与 chromium）",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "url": {
                            "type": "string",
                            "description": "起始 URL（如 https://example.com）",
                        },
                        "headless": {
                            "type": "boolean",
                            "description": "是否无头模式（默认 true）",
                        },
                        "max_actions": {
                            "type": "integer",
                            "description": "最大交互步数（可选，默认取环境配置）",
                        },
                    },
                    "required": ["url"],
                },
                "annotations": {
                    "readOnlyHint": False,
                    "destructiveHint": True,
                    "idempotentHint": False,
                    "openWorldHint": True,
                },
            },
            "verify.gateway": {
                "name": "verify.gateway",
                "description": "验证网关：对扫描报告（JSON/SARIF）做规则校验/互证/盲复现，并生成审计回执签名",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "input_path": {
                            "type": "string",
                            "description": "输入报告文件路径（JSON/SARIF，必填）",
                        },
                        "mode": {
                            "type": "string",
                            "enum": ["run", "verify"],
                            "description": "run=完整验证网关（默认）；verify=只校验已有审计回执",
                        },
                        "output_path": {
                            "type": "string",
                            "description": "输出校验后报告路径（可选）",
                        },
                        "receipt_path": {
                            "type": "string",
                            "description": "审计回执路径（可选，默认与报告同目录）",
                        },
                        "receipt_key": {
                            "type": "string",
                            "description": "审计回执签名密钥（可选）",
                        },
                        "use_llm": {
                            "type": "boolean",
                            "description": "是否启用 LLM 预筛（默认 false）",
                        },
                        "probe": {
                            "type": "boolean",
                            "description": "是否做存活探测（默认 false）",
                        },
                        "blind_repro": {
                            "type": "boolean",
                            "description": "盲复现：主动请求验证漏洞（危险操作，默认 false）",
                        },
                        "blind_sandbox": {
                            "type": "boolean",
                            "description": "盲复现在隔离沙箱内执行（默认 false）",
                        },
                        "blind_max": {
                            "type": "integer",
                            "description": "单轮盲复现目标上限（默认 40）",
                        },
                        "source": {
                            "type": "string",
                            "description": "标注输入来源（strix/burp/nuclei/...）；"
                                           "SARIF 会自动读取 tool 名（可选，与 CLI --source 同义）",
                        },
                    },
                    "required": ["input_path"],
                },
                "annotations": {
                    "readOnlyHint": False,
                    "destructiveHint": True,
                    "idempotentHint": False,
                    "openWorldHint": False,
                },
            },
            "exploit.verify": {
                "name": "exploit.verify",
                "description": "对单个漏洞做安全验证/利用确认（HTTP 重放 + OOB 回调 + SafeExploit 自动验证）。受危险操作门卫控制，默认拒绝——需 DANGEROUS_MODE=allow 或 DANGEROUS_ALLOW=exploit_verify。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "url": {
                            "type": "string",
                            "description": "漏洞所在 URL（含参数）",
                        },
                        "parameter": {
                            "type": "string",
                            "description": "存在漏洞的参数名",
                        },
                        "type": {
                            "type": "string",
                            "description": "漏洞类型：sqli / xss / cmdi / ssrf / lfi 等",
                        },
                        "payload": {
                            "type": "string",
                            "description": "触发 payload（可选）",
                        },
                        "interactsh_domain": {
                            "type": "string",
                            "description": "外部 OOB 回调域名（可选）",
                        },
                    },
                    "required": ["url", "parameter", "type"],
                },
                "annotations": {
                    "readOnlyHint": False,
                    "destructiveHint": True,
                    "idempotentHint": False,
                    "openWorldHint": False,
                },
            },
            "code.audit": {
                "name": "code.audit",
                "description": "代码安全审计：Semgrep + CodeQL + 依赖 CVE 扫描 + AI 复核，输出修复 diff 与 HTML 报告",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "repo": {
                            "type": "string",
                            "description": "本地仓库路径或 Git URL（如 https://github.com/org/repo.git）",
                        },
                        "lang": {
                            "type": "string",
                            "description": "主语言：python / javascript / java / go（默认 python）",
                        },
                    },
                    "required": ["repo"],
                },
                "annotations": {
                    "readOnlyHint": False,
                    "destructiveHint": False,
                    "idempotentHint": False,
                    "openWorldHint": False,
                },
            },
            "scan.deep": {
                "name": "scan.deep",
                "description": "单点深度渗透：ReAct 推理 Agent 对单个 URL 自主执行「侦察→思考→决策→执行→观察」循环，"
                               "动态调用 30 个检测工具，并带工具成功率学习与跨目标经验复用。"
                               "比 scan.start 更聚焦（只挖一个点）但更慢；适合对已知可疑接口深挖。"
                               "注意：① 慢——每轮约 20~35 秒（含 LLM 推理），默认 15 轮约 5~8 分钟，"
                               "建议先用 max_iterations=3 试探；② 返回的是 Agent 原始 finding，"
                               "severity/type 可能缺失（见返回值的 missing_severity_count）；"
                               "若需要完整的 CWE 映射、curl 复现命令与修复建议，请改用 scan.start（V100 全量扫描）。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": {
                            "type": "string",
                            "description": "目标 URL（精确到单页/单接口，如 https://example.com/search?id=1）",
                        },
                        "max_iterations": {
                            "type": "integer",
                            "description": "最大推理轮数（默认 15；越大越深但越慢，建议先用 3~5 试探）",
                        },
                    },
                    "required": ["target"],
                },
                "annotations": {
                    "readOnlyHint": False,
                    "destructiveHint": True,
                    "idempotentHint": False,
                    "openWorldHint": False,
                },
            },
            "scan.deep_remote": {
                "name": "scan.deep_remote",
                "description": "单点深度渗透（远程 Agent 模式）：把目标交给已配置的远程 AI Agent 自主执行深度渗透，"
                               "本地只转发请求与接收结果。默认关闭，需在 .env 中设置 REMOTE_DEEP_ENABLED=true；"
                               "危险操作 remote_deep_penetrate 默认 deny，需 DANGEROUS_MODE=allow 或 DANGEROUS_ALLOW=remote_deep_penetrate。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": {
                            "type": "string",
                            "description": "目标 URL（精确到单页/单接口，如 https://example.com/search?id=1）",
                        },
                        "max_iterations": {
                            "type": "integer",
                            "description": "最大推理轮数（默认 10；由远程 Agent 决定实际轮数）",
                        },
                    },
                    "required": ["target"],
                },
                "annotations": {
                    "readOnlyHint": False,
                    "destructiveHint": True,
                    "idempotentHint": False,
                    "openWorldHint": False,
                },
            },
            "intel.lookup": {
                "name": "intel.lookup",
                "description": "威胁情报查询：Shodan/Censys 对 IP 反查（开放端口、已知 CVE、产品指纹），FOFA 对域名做资产测绘。返回体逐源标注 configured/queried/found，未配置 API Key 时返回降级说明。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": {
                            "type": "string",
                            "description": "域名或 IP（Shodan/Censys 会解析为 IP 反查；FOFA 只对域名做资产测绘）",
                        },
                    },
                    "required": ["target"],
                },
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": True,
                },
            },
            "engine.list": {
                "name": "engine.list",
                "description": "列出所有已注册的确定性检测引擎（vulnclaw 的规则/签名引擎），含名称、描述与能力入口（scan=目标级 / check=参数级）。供 agent 选定要调用的引擎。",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                },
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
            },
            "engine.run": {
                "name": "engine.run",
                "description": "运行指定确定性检测引擎（融合 strix 的 agent 可调工具思路）。engine 为引擎名（见 engine.list）；"
                               "scan 型引擎传 target，check 型引擎传 url+param。返回 findings 列表。"
                               "【安全边界】目标必须为 http/https（其它 scheme 一律拒绝）；"
                               "配置了 ALLOWED_SCOPE 时目标必须落在白名单内，否则 fail-closed 拒绝、不发请求。"
                               "【门卫说明】本工具不在 DANGEROUS_OPS 名单内，默认 COMPLIANCE_MODE=ON 下不会被整体拒绝"
                               "（旧描述称'受危险操作门卫约束'与实现不符，已更正）。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "engine": {
                            "type": "string",
                            "description": "引擎名称（如 sqli / xss / ssrf / tls_security / api_security），见 engine.list",
                        },
                        "target": {
                            "type": "string",
                            "description": "目标 URL（scan 型引擎使用）",
                        },
                        "url": {
                            "type": "string",
                            "description": "带参数的完整 URL（check 型引擎使用，如 https://x/id=1）",
                        },
                        "param": {
                            "type": "string",
                            "description": "待检测参数名（check 型引擎使用）",
                        },
                        "jwt_token": {
                            "type": "string",
                            "description": "可选，传给支持 JWT 审计的引擎（如 api_security）",
                        },
                    },
                    "required": ["engine"],
                },
                "annotations": {
                    "readOnlyHint": False,
                    "destructiveHint": True,
                    "idempotentHint": False,
                    "openWorldHint": False,
                },
            },
            "report.get": {
                "name": "report.get",
                "description": "获取扫描报告原文（JSON）。可按 scan_id 精确匹配，缺省返回最近一次扫描的报告。"
                               "外部 Agent 据此消费结构化漏洞结论，无需再轮询 findings 列表。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "scan_id": {
                            "type": "string",
                            "description": "扫描任务 ID（可选，缺省返回最新报告）",
                        },
                    },
                    "required": [],
                },
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
            },
            "finding.review": {
                "name": "finding.review",
                "description": "对某个漏洞发现（finding）做人工复核回写，形成机检→人判→回流闭环。"
                               "verdict 为 confirmed / false_positive / pending；结果追加写入 {scan_id}_reviews.jsonl。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "scan_id": {"type": "string", "description": "扫描任务 ID"},
                        "finding_id": {"type": "string", "description": "finding 标识（来自报告的 id / title / type）"},
                        "verdict": {
                            "type": "string",
                            "enum": ["confirmed", "false_positive", "pending"],
                            "description": "复核结论",
                        },
                        "note": {"type": "string", "description": "复核备注（可选）"},
                    },
                    "required": ["scan_id", "finding_id", "verdict"],
                },
                "annotations": {
                    "readOnlyHint": False,
                    "destructiveHint": False,
                    "idempotentHint": False,
                    "openWorldHint": False,
                },
            },
            "burp.scan": {
                "name": "burp.scan",
                "description": "把 URL 提交给本机 Burp Pro Scanner 深度扫描并收割 issues"
                               "（需要 Burp 运行且 REST API 已开启；未运行时返回可用性说明，不报错崩溃）。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "url": {
                            "type": "string",
                            "description": "目标 URL",
                        },
                        "wait_timeout": {
                            "type": "number",
                            "description": "等待扫描终态的秒数（默认 120）",
                        },
                    },
                    "required": ["url"],
                },
                "annotations": {
                    "readOnlyHint": False,
                    "destructiveHint": True,
                    "idempotentHint": False,
                    "openWorldHint": True,
                },
            },
            "burp.intruder": {
                "name": "burp.intruder",
                "description": "Burp Intruder 模糊测试：对 URL 标记位（默认 FUZZ）逐 payload 发送，"
                               "收集 status/length/耗时差异表（需要 Burp 运行且已加载 "
                               "vulnclaw-bridge.jar 1.1.0+；不可用时返回可用性说明）。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "url": {
                            "type": "string",
                            "description": "目标 URL，含标记位（如 http://x/?q=FUZZ）",
                        },
                        "payloads": {
                            "type": "string",
                            "description": "逗号分隔的 payload 列表",
                        },
                        "marker": {
                            "type": "string",
                            "description": "标记占位符（默认 FUZZ）",
                        },
                        "concurrency": {
                            "type": "number",
                            "description": "并发数（默认 4，上限 16）",
                        },
                    },
                    "required": ["url", "payloads"],
                },
                "annotations": {
                    "readOnlyHint": False,
                    "destructiveHint": True,
                    "idempotentHint": False,
                    "openWorldHint": True,
                },
            },

            "http.probe": {
                "name": "http.probe",
                "description": "原始请求原语：agent 自主构造请求用（method/url/headers/body 任填）。"
                               "受五道出站闸 + scope 白名单约束；默认关闭（HTTP_PROBE_ENABLED=1 开启）。"
                               "响应体截断（16KB）防撑爆 agent 上下文；请求头脱敏入台账。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "url": {
                            "type": "string",
                            "description": "目标 URL（仅 http/https）",
                        },
                        "method": {
                            "type": "string",
                            "description": "HTTP 方法（默认 GET；支持 GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS）",
                        },
                        "headers": {
                            "type": "object",
                            "description": "附加请求头（键值对；落台账前经 redact_secrets 脱敏）",
                        },
                        "body": {
                            "type": "string",
                            "description": "请求体（可选）",
                        },
                        "timeout": {
                            "type": "number",
                            "description": "超时秒数（可选）",
                        },
                    },
                    "required": ["url"],
                },
                "annotations": {
                    "readOnlyHint": False,
                    "destructiveHint": True,
                    "idempotentHint": False,
                    "openWorldHint": True,
                },
            },
            "hypothesis.create": {
                "name": "hypothesis.create",
                "description": "提交漏洞假设（url/vuln_type/param/payload/rationale/confidence）。"
                               "假设进待复核队列（agent_hypotheses.jsonl），由下一次扫描的报告阶段消费；"
                               "本工具不做验证、绝不直接进 findings/报告。MCP_HYPOTHESIS_ENABLED=0 可关闭。",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "url": {
                            "type": "string",
                            "description": "假设针对的 URL（http/https）",
                        },
                        "vuln_type": {
                            "type": "string",
                            "description": "漏洞类型（必填，如 sqli / xss / ssrf）",
                        },
                        "param": {
                            "type": "string",
                            "description": "参数名（可选）",
                        },
                        "payload": {
                            "type": "string",
                            "description": "建议 payload（超长自动截断，不拒绝）",
                        },
                        "rationale": {
                            "type": "string",
                            "description": "假设理由（超长自动截断）",
                        },
                        "confidence": {
                            "type": "number",
                            "description": "置信度 0~1（可选）",
                        },
                        "scan_id": {
                            "type": "string",
                            "description": "关联扫描 ID（可选，必须是安全文件名片段）",
                        },
                    },
                    "required": ["url", "vuln_type"],
                },
                "annotations": {
                    "readOnlyHint": False,
                    "destructiveHint": False,
                    "idempotentHint": False,
                    "openWorldHint": False,
                },
            },
        }

    async def handle_request(self, request: dict) -> dict:
        method = request.get("method", "")
        req_id = request.get("id")
        params = request.get("params", {})

        try:
            if method == "initialize":
                result = await self._handle_initialize(params)
            elif method == "notifications/initialized":
                result = {}
            elif method == "tools/list":
                result = await self._handle_tools_list()
            elif method == "tools/call":
                result = await self._handle_tools_call(params)
            elif method == "ping":
                result = {}
            else:
                return self._error_response(req_id, -32601, f"Method not found: {method}")

            if req_id is not None:
                return self._success_response(req_id, result)
            return {}
        except ValueError as exc:
            # 2026-10-03 修 P1-4：入参校验失败此前统一回 -32603 InternalError，
            # 外部 AI 会把它当"平台内部故障"去重试/换模型/报 bug。
            # JSON-RPC 2.0 为这类错误定义了 -32602 Invalid params。
            # 各工具 handler 的参数校验统一抛 ValueError / MCPInvalidParams（其子类），
            # 这里一并按"入参错"归类；**真内部异常已改抛 RuntimeError**，走下面的 32603。
            logger.warning(f"MCP 请求参数非法: {exc}")
            if req_id is not None:
                return self._error_response(req_id, -32602, str(exc))
            return {}
        except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.error(f"MCP 请求处理异常: {exc}\n{traceback.format_exc()}")
            if req_id is not None:
                return self._error_response(req_id, -32603, str(exc))
            return {}

    async def _handle_initialize(self, params: dict) -> dict:
        self._client_capabilities = params.get("capabilities", {})
        self._initialized = True
        logger.info(f"MCP 客户端已连接，capabilities: {list(self._client_capabilities.keys())}")
        return {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {
                "tools": {},
            },
            "serverInfo": {
                "name": SERVER_NAME,
                "version": SERVER_VERSION,
            },
        }

    async def _handle_tools_list(self) -> dict:
        return {"tools": list(self._tools.values())}

    async def _handle_tools_call(self, params: dict) -> dict:
        tool_name = params.get("name", "")
        arguments = params.get("arguments", {})

        if tool_name not in self._tools:
            raise ValueError(f"Unknown tool: {tool_name}")

        if tool_name == "scan.start":
            return await self._tool_scan_start(arguments)
        elif tool_name == "scan.status":
            return await self._tool_scan_status(arguments)
        elif tool_name == "scan.findings":
            return await self._tool_scan_findings(arguments)
        elif tool_name == "scan.stop":
            return await self._tool_scan_stop(arguments)
        elif tool_name == "scan.api_audit":
            return await self._tool_scan_api_audit(arguments)
        elif tool_name == "scan.danger_guard_status":
            return await self._tool_danger_guard_status(arguments)
        elif tool_name == "browser.explore":
            return await self._tool_browser_explore(arguments)
        elif tool_name == "exploit.verify":
            return await self._tool_exploit_verify(arguments)
        elif tool_name == "verify.gateway":
            return await self._tool_verify_gateway(arguments)
        elif tool_name == "code.audit":
            return await self._tool_code_audit(arguments)
        elif tool_name == "scan.deep":
            return await self._tool_scan_deep(arguments)
        elif tool_name == "scan.deep_remote":
            return await self._tool_scan_deep_remote(arguments)
        elif tool_name == "intel.lookup":
            return await self._tool_intel_lookup(arguments)
        elif tool_name == "engine.list":
            return await self._tool_engine_list(arguments)
        elif tool_name == "engine.run":
            return await self._tool_engine_run(arguments)
        elif tool_name == "burp.scan":
            return await self._tool_burp_scan(arguments)
        elif tool_name == "burp.intruder":
            return await self._tool_burp_intruder(arguments)
        elif tool_name == "report.get":
            return await self._tool_report_get(arguments)
        elif tool_name == "http.probe":
            return await self._tool_http_probe(arguments)
        elif tool_name == "hypothesis.create":
            return await self._tool_hypothesis_create(arguments)
        elif tool_name == "finding.review":
            return await self._tool_finding_review(arguments)
        else:
            raise ValueError(f"Tool not implemented: {tool_name}")

    async def _tool_scan_start(self, args: dict) -> dict:
        # 2026-10-03 修 P0-5：旧代码只判 startswith(http/https)，`ftp://internal.corp/`
        # 会被拼成 `https://ftp://internal.corp/`；现统一走 _normalize_target_url（显式拒绝）。
        target = _normalize_target_url(args.get("target"), "target")

        scan_id = str(uuid.uuid4())[:8]
        max_tasks = args.get("max_tasks")
        initial_qps = args.get("initial_qps")

        job = ScanJob(
            scan_id=scan_id,
            target=target,
            status=ScanStatus.PENDING,
            created_at=time.time(),
        )
        # 2026-10-03 修 P1-6：队列饱和时 fail-fast，而不是靠丢事件让调用方拿到
        # 一个"已创建但永远不会跑"的假 pending 任务。
        if self._event_bus.is_saturated():
            raise MCPInvalidParams(
                f"事件队列已饱和（maxsize={self._event_bus.maxsize}），本次未创建任务；"
                f"请稍后重试，或先用 scan.status 确认已有任务进度"
            )
        await self._event_bus.register_job(job)

        await self._event_bus.publish({
            "type": "scan.start",
            "scan_id": scan_id,
            "target": target,
            "max_tasks": max_tasks,
            "initial_qps": initial_qps,
        })

        logger.info(f"MCP 扫描任务已创建: {scan_id} → {target}")
        return {
            "content": [{
                "type": "text",
                "text": json.dumps({
                    "scan_id": scan_id,
                    "target": target,
                    "status": "pending",
                    "message": f"扫描任务已创建，ID: {scan_id}。使用 scan.status 查询进度。",
                }, ensure_ascii=False),
            }],
        }

    async def _tool_scan_status(self, args: dict) -> dict:
        scan_id = args.get("scan_id", "").strip()
        if not scan_id:
            raise ValueError("scan_id 参数不能为空")

        job = await self._event_bus.get_job(scan_id)
        if job is None:
            raise ValueError(f"扫描任务不存在: {scan_id}")

        elapsed = 0.0
        if job.started_at:
            elapsed = (job.completed_at or time.time()) - job.started_at

        status_info = {
            "scan_id": job.scan_id,
            "target": job.target,
            "status": job.status.value,
            "progress": job.progress,
            "total_urls": job.total_urls,
            "scanned_urls": job.scanned_urls,
            "findings_count": len(job.findings),
            "elapsed_seconds": round(elapsed, 1),
            "error": job.error or None,
            # 2026-10-03 修 P1-6：把背压丢弃暴露出来，否则"扫了没结果"与
            # "请求根本没被 Worker 消费"在调用方看起来一模一样。
            "event_bus": self._event_bus.stats(),
        }

        return {
            "content": [{
                "type": "text",
                "text": json.dumps(status_info, ensure_ascii=False),
            }],
        }

    async def _tool_scan_stop(self, args: dict) -> dict:
        scan_id = (args.get("scan_id") or "").strip()
        if not scan_id:
            raise ValueError("scan_id 参数不能为空")

        job = await self._event_bus.get_job(scan_id)
        if job is None:
            raise ValueError(f"扫描任务不存在: {scan_id}")

        if job.status in (ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED):
            return {
                "content": [{
                    "type": "text",
                    "text": json.dumps({
                        "scan_id": scan_id,
                        "status": job.status.value,
                        "message": f"扫描已处于 {job.status.value} 状态，无需停止",
                    }, ensure_ascii=False),
                }],
            }

        if job._task is not None:
            job._task.cancel()
        else:
            # 任务仍在队列排队未真正启动：直接作废，避免 Worker 启动它
            await self._event_bus.update_job(
                scan_id,
                status=ScanStatus.CANCELLED,
                completed_at=time.time(),
            )
        await self._event_bus.publish({
            "type": "scan.stop",
            "scan_id": scan_id,
        })

        logger.info(f"MCP 已请求停止扫描: {scan_id}")
        return {
            "content": [{
                "type": "text",
                "text": json.dumps({
                    "scan_id": scan_id,
                    "status": "cancelling",
                    "message": f"已请求停止扫描 {scan_id}。使用 scan.status 确认最终状态。",
                }, ensure_ascii=False),
            }],
        }

    async def _tool_scan_findings(self, args: dict) -> dict:
        scan_id = args.get("scan_id", "").strip()
        if not scan_id:
            raise ValueError("scan_id 参数不能为空")

        job = await self._event_bus.get_job(scan_id)
        if job is None:
            raise ValueError(f"扫描任务不存在: {scan_id}")

        # 2026-10-12 补覆盖缺口：`status` 原样透传 job.status，而 job.status 只
        # 表示**任务生命周期**（COMPLETED 只说明 scan_worker 没抛异常），
        # 不表示**引擎真的跑了**。scan_worker 把所有引擎失败都吞进 report
        # （`core/scanner.py` 的引擎调度对单引擎异常容错），因此外部 agent
        # 拿到 "completed + total_findings=0" 时无法区分
        # 「所有引擎跑完、确实没发现问题」与「引擎全部失败/被拦下、一个都没跑成」。
        # 这里补 coverage 小节 + coverage_status，让 agent 自己能判。
        cov = _coverage_block(target=job.target)
        findings_data = {
            "scan_id": job.scan_id,
            "target": job.target,
            "status": job.status.value,
            "total_findings": len(job.findings),
            "findings": job.findings,
            "job_error": job.error or None,
            "coverage": cov,
            "coverage_status": cov["status"],
            "coverage_hint": cov["hint"],
        }
        if cov["status"] != "success" and not job.findings:
            # 0 findings + 覆盖有缺口 = 最容易被误读成"干净"的情形，显式点名
            findings_data["coverage_warning"] = (
                f"本次返回 0 个漏洞，但覆盖状态为 {cov['status']}：{cov['hint']}。"
                "**不得**据此断言目标不存在漏洞。"
            )

        return {
            "content": [{
                "type": "text",
                "text": json.dumps(findings_data, ensure_ascii=False, default=str),
            }],
        }

    async def _tool_scan_api_audit(self, args: dict) -> dict:
        """执行 API 深度安全审计（GraphQL DoS、速率限制绕过、JWT 重放）"""
        target = _normalize_target_url(args.get("target"), "target")

        jwt_token = args.get("jwt_token")

        from vulnclaw.core.utils import shared_session_lease
        from vulnclaw.engines.api_security_engines import APISecurityEngine

        try:
            # 2026-10-03：改用**租约**。原写法 `finally: close_shared_session()`
            # 会把scan_worker 正在跑整轮扫描的共享会话关掉 ⇒ 该轮扫描静默归零。
            async with shared_session_lease(target) as session:
                engine = APISecurityEngine()
                findings = await _run_quietly(engine.scan(target, session, jwt_token=jwt_token))
        except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.error(f"API 审计失败: {exc}\n{traceback.format_exc()}")
            raise RuntimeError(f"API 审计失败: {exc}")

        logger.info(f"MCP API 审计完成: {target}，发现 {len(findings)} 个问题")
        # 2026-10-12 补覆盖缺口：原 `status` 硬编码 "success"，而
        # `APISecurityEngine.scan` 内部 `_is_graphql_endpoint` 等探测对异常一律
        # `return False`（`engines/api_security_engines.py:152-153`）⇒
        # 目标不可达 / 全部探测抛错时 `findings=[]`，agent 拿到
        # "success + 0 findings"，会把「一个探测都没成功」读成「这个 API 没问题」。
        # 另注：`engine.scan` 内部若因白名单/fail-closed 直接 `return []`，
        # 同样无法从返回值区分。故必须外挂覆盖证据。
        cov = _coverage_block(target=target)
        payload = {
            "status": "success",
            "target": target,
            "findings_count": len(findings),
            "findings": findings,
            "coverage": cov,
            "coverage_status": cov["status"],
            "coverage_hint": cov["hint"],
        }
        if cov["status"] != "success" and not findings:
            payload["coverage_warning"] = (
                f"findings_count=0 但覆盖状态为 {cov['status']}：{cov['hint']}。"
                "**不得**据此断言该 API 不存在 GraphQL DoS / 速率限制绕过 / JWT 重放问题。"
            )
        return {
            "content": [{
                "type": "text",
                "text": json.dumps(payload, ensure_ascii=False, default=str),
            }],
        }

    async def _tool_danger_guard_status(self, args: dict) -> dict:
        """查询危险操作权限门卫状态与最近审批记录。"""
        from vulnclaw.core.danger_guard import guard, DANGEROUS_OPS

        return {
            "content": [{
                "type": "text",
                "text": json.dumps({
                    "mode": guard.mode,
                    "ops": [{"op": k, "description": v} for k, v in DANGEROUS_OPS.items()],
                    "recent_audit": guard.get_audit(20),
                    "hint": "dangerous 操作默认被拒绝；放行方式：--dangerous 或 DANGEROUS_MODE=allow 或 DANGEROUS_ALLOW=op1,op2",
                }, ensure_ascii=False, indent=2),
            }],
        }

    async def _tool_browser_explore(self, args: dict) -> dict:
        """AI 浏览器代理自主探索目标站点。"""
        from vulnclaw.core.browser_ai_agent import BrowserAIAgent, HAS_PLAYWRIGHT

        url = _normalize_target_url(args.get("url"), "url")

        if not HAS_PLAYWRIGHT:
            raise ValueError("Playwright 未安装，无法使用浏览器探索；请执行 pip install playwright && playwright install chromium")

        agent = BrowserAIAgent(headless=bool(args.get("headless", True)))
        if args.get("max_actions"):
            agent.max_actions = int(args["max_actions"])

        logger.info(f"MCP 浏览器探索: {url}")
        result = await _run_quietly(agent.explore(url))

        return {
            "content": [{
                "type": "text",
                "text": json.dumps({
                    "url": url,
                    "total_actions": result.get("total_actions", 0),
                    "apis": result.get("all_apis", []),
                    "history": result.get("history", []),
                }, ensure_ascii=False, indent=2, default=str),
            }],
        }

    async def _tool_exploit_verify(self, args: dict) -> dict:
        """对单个漏洞做安全验证/利用确认（受危险操作门卫控制）。"""
        from vulnclaw.core.danger_guard import guard
        from vulnclaw.core.exploit_verify import safe_verify_vulnerability
        from vulnclaw.core.utils import shared_session_lease

        url = (args.get("url") or "").strip()
        parameter = (args.get("parameter") or "").strip()
        vuln_type = (args.get("type") or "").strip()
        if not url or not parameter or not vuln_type:
            raise MCPInvalidParams("url / parameter / type 三个参数均为必填")
        # 2026-10-03 修 P0-5：复用验证会主动重打目标，scheme 必须显式合法。
        url = _normalize_target_url(url, "url")

        vuln = {
            "url": url,
            "parameter": parameter,
            "type": vuln_type,
            "payload": args.get("payload", ""),
        }

        try:
            # 2026-10-03：租约用法，理由同 _tool_scan_api_audit。
            async with shared_session_lease(url) as session:
                result = await _run_quietly(
                    safe_verify_vulnerability(vuln, session, args.get("interactsh_domain"))
                )
        except Exception as exc:  # noqa: BLE001
            logger.error(f"MCP 利用验证失败: {exc}\n{traceback.format_exc()}")
            raise RuntimeError(f"利用验证失败: {exc}")

        payload = {
            "url": url,
            "parameter": parameter,
            "type": vuln_type,
            "result": result,
            "guard_mode": guard.mode,
        }
        if not result.get("exploitable"):
            payload["hint"] = (
                "未判定为可利用。若 reason 为 danger_denied，说明被权限门卫拒绝："
                "设置 DANGEROUS_MODE=allow 或 DANGEROUS_ALLOW=exploit_verify 后重试"
            )

        logger.info(f"MCP 利用验证完成: {url} → exploitable={result.get('exploitable')}")
        return {"content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2, default=str)}]}

    async def _tool_scan_deep(self, args: dict) -> dict:
        """单点深度渗透：ReAct 推理 Agent 自主循环（侦察→思考→决策→执行→观察）。"""
        from vulnclaw.ai.dispatcher import ReActAgent
        from vulnclaw.core.utils import shared_session_lease

        target = _normalize_target_url(args.get("target"), "target")

        max_iterations = args.get("max_iterations")
        if max_iterations is not None:
            try:
                max_iterations = max(1, int(max_iterations))
            except (TypeError, ValueError):
                raise MCPInvalidParams("max_iterations 必须是正整数")

        logger.info(f"MCP 深度渗透: {target} (max_iterations={max_iterations or '默认'})")

        try:
            # 2026-10-03：租约用法，理由同 _tool_scan_api_audit。
            async with shared_session_lease(target) as session:
                agent = ReActAgent(target, session, max_iterations=max_iterations)
                report = await _run_quietly(agent.run())
        except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.error(f"MCP 深度渗透失败: {exc}\n{traceback.format_exc()}")
            raise RuntimeError(f"深度渗透失败: {exc}")

        vulnerabilities = report.get("vulnerabilities", []) or []
        # ReAct Agent 产出的是原始 finding，部分缺少 severity；如实统计而非静默补默认值
        missing_severity = sum(1 for v in vulnerabilities if not v.get("severity"))
        logger.info(f"MCP 深度渗透完成: {target} → {len(vulnerabilities)} 个漏洞（缺 severity: {missing_severity}）")

        return {
            "content": [{
                "type": "text",
                "text": json.dumps({
                    "status": "success",
                    "target": target,
                    "elapsed_seconds": report.get("elapsed_seconds"),
                    "iterations": report.get("iterations"),
                    "total_actions": report.get("total_actions"),
                    "findings_count": len(vulnerabilities),
                    "missing_severity_count": missing_severity,
                    "severity_stats": report.get("severity_stats", {}),
                    "tech_stack": report.get("tech_stack"),
                    "failed_params": report.get("failed_params", []),
                    "vulnerabilities": vulnerabilities,
                }, ensure_ascii=False, indent=2, default=str),
            }],
        }

    async def _tool_scan_deep_remote(self, args: dict) -> dict:
        """单点深度渗透（远程 Agent 模式）：把目标交给远程 AI Agent 自主执行。"""
        from vulnclaw.ai.remote_agents import delegate_deep
        from vulnclaw.core.danger_guard import guard

        if not settings.remote_deep_enabled:
            raise ValueError(
                "远程深度渗透未启用。请在 .env 中设置 REMOTE_DEEP_ENABLED=true 并配置 REMOTE_AGENTS。"
            )

        target = _normalize_target_url(args.get("target"), "target")

        max_iterations = args.get("max_iterations")
        if max_iterations is not None:
            try:
                max_iterations = max(1, int(max_iterations))
            except (TypeError, ValueError):
                raise MCPInvalidParams("max_iterations 必须是正整数")

        if not guard.require_approval("remote_deep_penetrate", f"target={target}"):
            return {
                "content": [{
                    "type": "text",
                    "text": json.dumps({
                        "status": "denied",
                        "target": target,
                        "reason": "DangerGuard 拒绝远程深度渗透（remote_deep_penetrate）；"
                                  "需 DANGEROUS_MODE=allow 或 DANGEROUS_ALLOW=remote_deep_penetrate",
                    }, ensure_ascii=False, indent=2),
                }],
            }

        logger.info(f"MCP 远程深度渗透: {target} (max_iterations={max_iterations or '默认'})")
        report = await delegate_deep(
            target=target,
            context={"source": "mcp", "max_iterations": max_iterations},
            max_iterations=max_iterations or 10,
        )
        if report is None:
            raise ValueError("远程深度渗透失败：未配置可用远程 Agent 或全部委派失败")

        # 兼容两种远程返回结构：直接是漏洞数组 / 含 vulnerabilities/findings 字段
        vulnerabilities = report.get("vulnerabilities") or report.get("findings") or []
        if not vulnerabilities and isinstance(report, list):
            vulnerabilities = report

        # 2026-10-12 补覆盖缺口：原 `status` 硬编码 "success"，而
        # `delegate_deep` 侧的发现完全来自**远程 Agent 自述**（无本地引擎、无本地账本），
        # 既无法核对"远程 agent 到底做了什么"，也无法在 `findings_count=0` 时区分
        # 「远程 agent 跑完了、确实没发现」与「远程 agent 早退 / 上下文截断 / 只做了几步」。
        # 外部 agent 最容易被这个骗到 ⇒ 补覆盖证据 + 显式声明"本地账本不覆盖远程执行"。
        cov = _coverage_block(target=target)
        cov["scope"] = "local_process_only"
        cov["covers_remote_run"] = False
        cov["remote_report_present"] = report is not None
        cov["hint"] = (
            "本次执行由**远程 Agent** 完成，本地覆盖账本不描述远程执行过程"
            "（无法据此判断远程 agent 是否跑完）；findings_count=0 只代表"
            "远程 agent 自述无发现，不等于目标无漏洞。" + (" " + cov["hint"] if cov["hint"] else "")
        )
        payload = {
            "status": "success",
            "mode": "remote_deep",
            "target": target,
            "findings_count": len(vulnerabilities),
            "report": report,
            "coverage": cov,
            "coverage_status": cov["status"],
            "coverage_hint": cov["hint"],
        }
        if not vulnerabilities:
            payload["coverage_warning"] = (
                "findings_count=0：这是远程 agent 自述的结果，无本地证据可交叉核对；"
                "**不得**据此断言目标不存在漏洞。"
            )
        return {
            "content": [{
                "type": "text",
                "text": json.dumps(payload, ensure_ascii=False, indent=2, default=str),
            }],
        }

    async def _tool_verify_gateway(self, args: dict) -> dict:
        from vulnclaw.core.verification_gateway import run_gateway, verify_gateway_output

        input_path = (args.get("input_path") or "").strip()
        if not input_path:
            raise MCPInvalidParams("input_path 参数不能为空")

        try:
            if args.get("mode") == "verify":
                result = verify_gateway_output(
                    output_path=input_path,
                    receipt_path=(args.get("receipt_path") or ""),
                    secret=(args.get("receipt_key") or ""),
                )
            else:
                result = await run_gateway(
                    input_path=input_path,
                    output_path=(args.get("output_path") or ""),
                    receipt_path=(args.get("receipt_path") or ""),
                    probe=bool(args.get("probe", False)),
                    use_llm=bool(args.get("use_llm", False)),
                    source=(args.get("source") or ""),
                    receipt_key=(args.get("receipt_key") or ""),
                    blind_repro=bool(args.get("blind_repro", False)),
                    blind_sandbox=bool(args.get("blind_sandbox", False)),
                    blind_max=int(args.get("blind_max", 40) or 40),
                )
        except Exception as exc:  # noqa: BLE001
            logger.error(f"MCP verify.gateway 失败: {exc}\n{traceback.format_exc()}")
            raise RuntimeError(f"验证网关执行失败: {exc}")

        logger.info(f"MCP verify.gateway 完成: input={input_path} ok={result.get('ok')}")
        return {
            "content": [{
                "type": "text",
                "text": json.dumps(result, ensure_ascii=False, indent=2, default=str),
            }],
        }

    async def _tool_code_audit(self, args: dict) -> dict:
        """代码安全审计（Semgrep + CodeQL + 依赖 CVE + AI 复核）。"""
        from argparse import Namespace

        from vulnclaw.config import PROJECT_CACHE_DIR
        from vulnclaw.runners.code_audit_runner import run_code_audit

        repo = (args.get("repo") or "").strip()
        if not repo:
            raise MCPInvalidParams("repo 参数不能为空（本地路径或 Git URL）")
        lang = (args.get("lang") or "python").strip()

        logger.info(f"MCP 代码审计: {repo} (lang={lang})")
        started_at = time.time()
        # run_code_audit 会 print 大量进度到 stdout，必须隔离以免污染 JSON-RPC 流
        await _run_quietly(run_code_audit(Namespace(code=repo, repo=repo, lang=lang)))

        from pathlib import Path
        summary_path = Path(PROJECT_CACHE_DIR) / "reports" / "code_audit_summary.json"
        summary: dict = {}
        # 摘要文件是**跨次调用复用**的同一路径：若本次 run_code_audit 中途崩掉、
        # 没能重写摘要，直接读会拿到**上一次的旧摘要**⇒ 又变成"看起来扫过了"。
        # 因此只接受本次调用窗口内写出的摘要，否则视为 unknown。
        try:
            fresh = summary_path.is_file() and summary_path.stat().st_mtime >= started_at - 1
        except OSError as exc:
            logger.warning(f"代码审计摘要 stat 失败: {exc}")
            fresh = False
        if fresh:
            try:
                summary = json.loads(summary_path.read_text(encoding="utf-8"))
            except Exception as exc:  # noqa: BLE001
                logger.warning(f"代码审计摘要解析失败: {exc}")

        # 2026-10-03 修 P0-2：status 原为硬编码 "success"，而 `run_code_audit` 把
        # 所有失败都吞进 `errors` 并恒 `return 0`（`code_audit_runner.py:1006`）
        # ⇒ 提交**不存在的 Git URL** 也拿到 success + 计数全 0，外部 agent 会把
        # "根本没扫成" 读成 "扫过了、没发现问题"。现在按实际结果推导：
        #   error   —— 一条都没扫成（仓库都没克隆下来）
        #   partial —— 部分扫描器失败/被跳过，结果不完整
        #   unknown —— 摘要没生成，无法判定是否真扫过
        #   success —— 全部扫描器跑完
        errors = list(summary.get("errors") or []) if isinstance(summary, dict) else []
        fatal_markers = ("仓库克隆失败", "克隆失败")
        fatal = [e for e in errors if any(m in str(e) for m in fatal_markers)]
        counts = {
            key: int(summary.get(key) or 0)
            for key in ("semgrep", "codeql", "dependency_cve", "ai_validated")
        } if isinstance(summary, dict) else {}
        if not summary:
            status = "unknown"
            hint = ("摘要未在本次调用内生成（可能 runner 中途失败或读了上一轮旧摘要），"
                    "无法判定审计是否真正执行过；请查看 summary_path 与执行日志")
        elif fatal:
            status = "error"
            hint = "仓库不可达/克隆失败，本次没有产生任何有效审计结果"
        elif errors:
            status = "partial"
            hint = "部分扫描器失败或被跳过，结果不完整，不能当作'已完整审计'"
        else:
            status = "success"
            hint = "全部扫描器执行完成"

        return {
            "content": [{
                "type": "text",
                "text": json.dumps({
                    "status": status,
                    "repo": repo,
                    "lang": lang,
                    "audited": bool(summary) and not fatal,
                    "summary_generated": bool(summary),
                    "scanned_counters": counts,
                    "errors_count": len(errors),
                    "errors": errors,
                    "hint": hint,
                    "summary": summary or "摘要未生成（见执行日志）",
                    "summary_path": str(summary_path),
                }, ensure_ascii=False, indent=2, default=str),
            }],
        }

    async def _tool_intel_lookup(self, args: dict) -> dict:
        """威胁情报查询。

        - Shodan / Censys：IP 反查（Shodan 优先、Censys 兜底）；
        - FOFA：**域名型 target** 的资产测绘（``domain_query`` 生成 ``domain="..."``，
          拿 IP 去套是错误查询语法，故 IP target 不会触发 FOFA 查询）；
        - ``providers`` 逐源上报本次**是否真的发起了查询**（configured/queried/found），
          不再拿"凭据已配置"冒充"参与过"——否则只配 FOFA 的用户会收到
          "未查到情报"，把"根本没查"说成"查了没收录"（假阴性 + 假保证）。
        """
        target = (args.get("target") or "").strip()
        if not target:
            raise ValueError("target 参数不能为空（域名或 IP）")

        from vulnclaw.modules.intelligence.fofa_client import FofaClient, domain_query
        from vulnclaw.modules.intelligence.shodan_client import (
            CensysClient,
            ShodanClient,
            resolve_ip,
        )

        shodan, censys, fofa = ShodanClient(), CensysClient(), FofaClient()
        host = _intel_host_of(target)
        ip_literal = _is_ip_literal(host)
        providers: dict[str, dict] = {
            "shodan": {"configured": shodan.enabled, "queried": False, "found": 0},
            "censys": {"configured": censys.enabled, "queried": False, "found": 0},
            "fofa": {"configured": fofa.enabled, "queried": False, "found": 0},
        }
        if not any(p["configured"] for p in providers.values()):
            return {
                "content": [{
                    "type": "text",
                    "text": json.dumps({
                        "target": target,
                        "available": False,
                        "query_status": "no_provider_configured",
                        "providers": providers,
                        "reason": (
                            "未配置 SHODAN_API_KEY / CENSYS_API_ID/SECRET / "
                            "FOFA_EMAIL / FOFA_KEY，情报查询不可用"
                        ),
                    }, ensure_ascii=False, indent=2),
                }],
            }

        # --- FOFA 资产测绘：只吃域名（IP 套 domain_query 是错误查询语法）---
        fofa_assets: list = []
        if fofa.enabled and not ip_literal:
            providers["fofa"]["queried"] = True
            try:
                fofa_assets = await _run_quietly(fofa.search(domain_query(host)))
            except Exception as exc:  # noqa: BLE001 — 情报非关键路径，只能降级
                logger.debug(f"🌐 [FOFA] 资产测绘异常，降级跳过: {exc}")
            providers["fofa"]["found"] = len(fofa_assets)

        # --- IP 反查：逐源记录是否真的发起（Shodan 命中则不再兜底 Censys）---
        ip = await resolve_ip(target)
        info: Optional[dict] = None
        if ip:
            if shodan.enabled:
                providers["shodan"]["queried"] = True
                try:
                    info = await _run_quietly(shodan.host_info(ip))
                except Exception as exc:  # noqa: BLE001
                    logger.debug(f"🌐 [Shodan] 查询异常，降级跳过: {exc}")
                providers["shodan"]["found"] = 1 if info else 0
            if not info and censys.enabled:
                providers["censys"]["queried"] = True
                try:
                    info = await _run_quietly(censys.host_info(ip))
                except Exception as exc:  # noqa: BLE001
                    logger.debug(f"🌐 [Censys] 查询异常，降级跳过: {exc}")
                providers["censys"]["found"] = 1 if info else 0

        queried = [name for name, p in providers.items() if p["queried"]]
        if not ip and not ip_literal and not queried:
            # 域名解析失败且没有任何数据源发起过查询：保持原语义（明确报错）
            raise ValueError(f"无法解析目标 IP: {target}")

        intel: Any = info if isinstance(info, dict) else None
        if fofa_assets:
            intel = dict(intel or {})
            intel["fofa_assets"] = fofa_assets

        available = bool(info) or bool(fofa_assets)
        if available:
            query_status = "queried_with_results"
        elif queried:
            query_status = "queried_but_empty"
        else:
            query_status = "configured_but_not_queried"

        if not available:
            if query_status == "queried_but_empty":
                intel = (
                    f"已查询 {'/'.join(queried)}，均未收录该目标"
                    "（这是「查了没收录」，不是「没查询」）"
                )
            else:
                idle = [
                    name for name, p in providers.items()
                    if p["configured"] and not p["queried"]
                ]
                why = (
                    "FOFA 只做域名/资产测绘（domain=\"...\" 语法），IP 目标需配置 "
                    "SHODAN/CENSYS 才能反查"
                    if ip_literal
                    else "域名未解析出 IP，且可用数据源均未发起查询"
                )
                intel = f"未发起任何查询（已配置未查询: {'/'.join(idle)}）；原因: {why}"

        return {
            "content": [{
                "type": "text",
                "text": json.dumps({
                    "target": target,
                    "ip": ip or "",
                    "available": available,
                    "query_status": query_status,
                    "providers": providers,
                    "intel": intel,
                }, ensure_ascii=False, indent=2, default=str),
            }],
        }

    async def _tool_engine_list(self, args: dict) -> dict:
        """列出所有已注册确定性检测引擎及其能力入口。"""
        from vulnclaw.core.scanner import get_all_engines, engine_capability

        items = []
        from vulnclaw.core.scanner import engine_param_schema as _engine_schema
        for eng in get_all_engines():
            has_scan, has_check = engine_capability(eng)
            caps = []
            if has_scan:
                caps.append("scan")
            if has_check:
                caps.append("check")
            items.append({
                "name": eng.name,
                "description": getattr(eng, "description", "") or "",
                "capabilities": caps,
                # SP7: 逐引擎 OpenAPI 式入参 schema（常驻主链路）
                "schema": _engine_schema(eng),
            })

        logger.info(f"MCP engine.list → {len(items)} 个引擎")
        return {
            "content": [{
                "type": "text",
                "text": json.dumps({
                    "count": len(items),
                    "engines": items,
                }, ensure_ascii=False, indent=2, default=str),
            }],
        }

    async def _tool_burp_scan(self, args: dict) -> dict:
        """burp.scan：URL 提交本机 Burp Pro Scanner 并收割 issues。

        复用 ai.tools 的 fetch_burp_issues 可执行工具（同一实现，双入口：
        MCP 外部 agent 与内部 agent 都能点）。Burp 未运行时返回可用性说明。
        """
        url = _normalize_target_url(args.get("url"), "url")
        try:
            wait_timeout = int(args.get("wait_timeout") or 120)
        except (TypeError, ValueError):
            wait_timeout = 120

        from vulnclaw.ai.tools import execute_tool

        result = await execute_tool("fetch_burp_issues", url=url, wait_timeout=wait_timeout)
        if result.get("success"):
            logger.info(f"MCP burp.scan: {url} → {result.get('count', 0)} issues")
        else:
            logger.info(f"MCP burp.scan: {url} → {result.get('error', '未获取 issue')}")
        return {
            "content": [{
                "type": "text",
                "text": json.dumps(result, ensure_ascii=False),
            }],
        }

    async def _tool_burp_intruder(self, args: dict) -> dict:
        """burp.intruder：真 Intruder 模糊测试（扩展桥 1.1.0+）。

        复用 ai.tools 的 burp_intruder 可执行工具（同一实现，双入口：
        MCP 外部 agent 与内部 agent 都能点）。桥不可用时返回可用性说明。
        """
        url = str(args.get("url", "")).strip()
        payloads = str(args.get("payloads", "")).strip()
        if not payloads:
            raise MCPInvalidParams("payloads 参数不能为空（逗号分隔）")
        url = _normalize_target_url(url, "url")
        try:
            concurrency = int(args.get("concurrency") or 4)
        except (TypeError, ValueError):
            concurrency = 4

        from vulnclaw.ai.tools import execute_tool

        result = await execute_tool(
            "burp_intruder", url=url, payloads=payloads,
            marker=str(args.get("marker") or "FUZZ"), concurrency=concurrency)
        if result.get("success"):
            logger.info(f"MCP burp.intruder: {url} → {result.get('ok', 0)}/{result.get('count', 0)}")
        else:
            logger.info(f"MCP burp.intruder: {url} → {result.get('error', '未完成')}")
        return {
            "content": [{
                "type": "text",
                "text": json.dumps(result, ensure_ascii=False),
            }],
        }

    def _report_dir(self):
        """扫描报告目录（延迟导入，避免与 scan_runner 循环依赖）。"""
        from vulnclaw.runners.scan_runner import REPORT_DIR
        return REPORT_DIR

    async def _tool_report_get(self, args: dict) -> dict:
        """report.get：读取扫描报告原文。按 scan_id 精确匹配，缺省返回最新报告。"""
        import glob as _glob
        import os as _os
        from vulnclaw.core.utils import (list_archived_report_names,
                                         read_archived_report_text)
        scan_id = (args.get("scan_id") or "").strip()
        report_dir = self._report_dir()

        def _archived_lookup(want: str):
            """归档里按 scan_id 子串找一份报告 → (条目名, 原文)；没有则 (None, None)。

            2026-10-05：`compact_runtime_artifacts` 每次扫描启动会把冷 `report_*`
            **全量**收进 `reports_archive*.zip`（活文件窗口默认 1h）⇒ 此后活目录为空，
            只 glob 活目录会让本工具对**所有历史扫描**都报"未找到"。
            """
            cands = sorted(n for n in list_archived_report_names(report_dir)
                           if not want or want in _os.path.basename(n))
            if not cands:
                return None, None
            return cands[-1], read_archived_report_text(report_dir, cands[-1])

        def _payload(name: str, report: dict, archived: bool) -> dict:
            out = {
                "report_file": _os.path.basename(name),
                "scan_id_hint": scan_id or None,
                "report": report,
            }
            if archived:
                out["archived"] = True
            return {"content": [{"type": "text",
                                 "text": json.dumps(out, ensure_ascii=False,
                                                    default=str)}]}

        try:
            files = sorted(_glob.glob(str(report_dir / "report_*.json")),
                           key=_os.path.getmtime, reverse=True)
        except OSError as e:
            raise ValueError(f"报告目录不可访问: {e}")
        if scan_id:
            matched = [f for f in files if scan_id in _os.path.basename(f)]
            if not matched:
                # 2026-10-03 修**跨扫描静默兜底**（P0-1，实测：请求 scan_id=AAA11111
                # 却返回了 report_BBB22222.json、且 scan_id_hint 仍标着 AAA11111）
                # ⇒ 外部 agent 会把**另一个目标**的漏洞清单当成本次扫描结论去写报告。
                # 工具描述（:549-550）承诺"精确匹配"，实现却是"子串匹配 + 兜底全量" ⇒
                # 改为 fail-closed：匹配不到就报错，绝不返回别的扫描。
                # 2026-10-05：fail-closed **不变**，但把查找面从"活目录"扩到"活目录+归档"
                # —— 归档里确实有该 scan_id 时返回它是**精确匹配**，不是兜底。
                _name, _text = _archived_lookup(scan_id)
                if _name is None:
                    raise ValueError(
                        f"未找到 scan_id={scan_id} 的报告（不做跨扫描兜底：宁可报错，"
                        f"也不能把其它扫描的结果当成本次结论）"
                    )
                try:
                    return _payload(_name, json.loads(_text), True)
                except Exception as e:  # noqa: BLE001
                    raise ValueError(f"归档报告读取失败 {_name}: {e}")
            files = matched
        if not files:
            # 活目录为空（已被归档轮转清空）→ 退回归档里最新的一份
            _name, _text = _archived_lookup("")
            if _name is None:
                raise ValueError("未找到任何扫描报告")
            try:
                return _payload(_name, json.loads(_text), True)
            except Exception as e:  # noqa: BLE001
                raise ValueError(f"归档报告读取失败 {_name}: {e}")
        latest = files[0]
        try:
            with open(latest, encoding="utf-8") as fh:
                report = json.load(fh)
        except Exception as e:  # noqa: BLE001
            raise ValueError(f"报告读取失败: {e}")
        return _payload(latest, report, False)

    async def _tool_finding_review(self, args: dict) -> dict:
        """finding.review：人工复核回写，形成机检→人判→回流闭环。"""
        scan_id = (args.get("scan_id") or "").strip()
        finding_id = (args.get("finding_id") or "").strip()
        verdict = (args.get("verdict") or "").strip()
        if not scan_id or not finding_id:
            raise ValueError("scan_id 与 finding_id 必填")
        if verdict not in ("confirmed", "false_positive", "pending"):
            raise ValueError("verdict 必须为 confirmed / false_positive / pending 之一")
        # 2026-10-03 修**路径穿越**（P0-4）：`scan_id`/`finding_id` 此前只`.strip()` 就参与
        # 拼路径并 `mkdir(parents=True)` ⇒ 实测 `scan_id="../../../../pwned"` 会在
        # `_runtime_cache/reports` **之外**创建目录并追加写 jsonl（note 还是自由文本）。
        # 对外 MCP 是不可信输入面 ⇒ 这里要求两者是**安全文件名片段**。
        # 2026-10-03 起改为调用共享工具 `validate_safe_filename_fragment`
        # （原先此处内联一份，dashboard 漏检 ⇒ 已收敛为唯一实现）。
        from vulnclaw.core.utils import validate_safe_filename_fragment
        validate_safe_filename_fragment(scan_id, field="scan_id")
        validate_safe_filename_fragment(finding_id, field="finding_id")
        note = (args.get("note") or "").strip()
        review = {
            "scan_id": scan_id,
            "finding_id": finding_id,
            "verdict": verdict,
            "note": note,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
        }
        review_path = self._report_dir() / f"{scan_id}_reviews.jsonl"
        try:
            review_path.parent.mkdir(parents=True, exist_ok=True)
            with open(review_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(review, ensure_ascii=False) + "\n")
        except OSError as e:
            raise ValueError(f"复核回写失败: {e}")
        logger.info(f"MCP finding.review: {scan_id}/{finding_id} → {verdict}")
        return {"content": [{"type": "text",
                             "text": json.dumps({"ok": True, "saved": str(review_path),
                                                  "review": review}, ensure_ascii=False)}]}

    async def _tool_engine_run(self, args: dict) -> dict:
        """运行指定确定性检测引擎（scan / check 由引擎能力自动选择）。"""
        from vulnclaw.core.scanner import run_engine

        engine_name = (args.get("engine") or "").strip()
        if not engine_name:
            raise MCPInvalidParams("engine 参数不能为空（可用引擎见 engine.list）")

        target = (args.get("target") or "").strip()
        url = (args.get("url") or "").strip()
        param = (args.get("param") or "").strip()
        jwt_token = args.get("jwt_token")

        # 2026-10-03 修 P0-5（`engine.run` 曾是绕过 D2 域约束的后门）：
        #   本工具直调 `core.scanner.run_engine`，**不经 taskgen** ⇒
        #   `phases_executor._engine_task_target_allowed`（D2，默认
        #   ENGINE_TARGET_SCOPE_ENFORCE=true）拿它完全没辙；而旧代码连 scheme 都没校验
        #   （实测 `ftp://internal.corp/` 被 run_engine 拼成 `https://ftp://internal.corp/`），
        #   且 ALLOWED_SCOPE / EGRESS_ALLOWLIST / SSRF_GUARD 默认全关或为空 ⇒ 零兜底。
        # 这里补齐与 taskgen 同口径的两道闸：scheme 白名单 + ALLOWED_SCOPE 域约束（fail-closed）。
        # ⚠️ 刻意**不**把它登记进 DANGEROUS_OPS：那会让 engine.run 在默认
        # COMPLIANCE_MODE=ON 下被整体拒绝，等于砍掉默认可用能力面（与审计要求相悖）。
        if url:
            url = _normalize_target_url(url, "url")
        if target:
            target = _normalize_target_url(target, "target")
        effective = url or target
        if effective:
            _assert_target_in_scope(effective, "url" if url else "target")

        kwargs = {}
        if jwt_token:
            kwargs["jwt_token"] = jwt_token

        logger.info(f"MCP engine.run: {engine_name} (target={target or url}, param={param or '-'})")
        try:
            findings = await run_engine(
                engine_name,
                target=target or None,
                url=url or None,
                param=param or None,
                **kwargs,
            )
        except ValueError as exc:
            # run_engine 的 ValueError 均为"引擎不存在/无可用入口"等入参问题
            raise MCPInvalidParams(str(exc))
        except Exception as exc:  # noqa: BLE001
            logger.error(f"MCP engine.run 失败: {exc}\n{traceback.format_exc()}")
            raise RuntimeError(f"引擎执行失败: {exc}")

        findings = findings or []
        return {
            "content": [{
                "type": "text",
                "text": json.dumps({
                    "engine": engine_name,
                    "target": target or url,
                    "findings_count": len(findings),
                    "findings": findings,
                }, ensure_ascii=False, indent=2, default=str),
            }],
        }

    async def _tool_http_probe(self, args: dict) -> dict:
        """http.probe：外部 agent 的原始请求原语（默认关闭）。

        安全边界（缺一不可）：
        (a) settings.http_probe_enabled 为假 ⇒ 结构化"未启用"，不抛错不崩；
        (b) scheme 只允许 http/https（_normalize_target_url fail-closed）；
        (c) 复用既有出站收口五道闸（与 http_client._http2_request 同序同口径）：
            check_kill_switch → check_egress → check_ssrf →
            check_request_budget → verify_ssrf_resolution_pin；外加 ALLOWED_SCOPE
            白名单（_assert_target_in_scope，与 engine.run 同口径；httpx
            event_hooks 的 _scope_guard 继续兜住重定向落点）；
        (d) 响应体截断到 _HTTP_PROBE_BODY_LIMIT（16KB），超出标 truncated: true；
        (e) 请求头经 redact_secrets 脱敏后才进日志/返回/台账；
        (f) 每次调用落 policy_ledger（kind="danger"，reason 前缀 http_probe）。
        """
        def _reply(payload: dict) -> dict:
            return {"content": [{"type": "text",
                                 "text": json.dumps(payload, ensure_ascii=False)}]}

        url_raw = str(args.get("url") or "").strip()
        method = str(args.get("method") or "GET").strip().upper()
        headers_in = args.get("headers") if isinstance(args.get("headers"), dict) else {}
        body = args.get("body")
        body = None if body in (None, "") else str(body)
        try:
            timeout = float(args.get("timeout")) if args.get("timeout") is not None else None
        except (TypeError, ValueError):
            timeout = None

        # (a) 总开关：默认关。结构化说明怎么开，不抛错。
        if not bool(settings.http_probe_enabled):
            _probe_ledger(url_raw or "-", "denied",
                          "http_probe disabled（HTTP_PROBE_ENABLED 未开启）")
            return _reply({
                "enabled": False,
                "sent": False,
                "error": "http_probe_disabled",
                "message": "http.probe 默认关闭：这是原始请求原语，必须显式打开。",
                "how_to_enable": "设置环境变量 HTTP_PROBE_ENABLED=1（或 .env 同名项）后重启 "
                                 "MCP server；开启后仍受五道出站闸 + ALLOWED_SCOPE 白名单约束。",
            })

        if method not in _HTTP_PROBE_METHODS:
            raise MCPInvalidParams(
                f"method 只支持 {','.join(_HTTP_PROBE_METHODS)}，收到 {method}")
        # (b) scheme 白名单（不猜测也不拼接；非 http/https 一律拒绝）
        url = _normalize_target_url(url_raw, "url")
        # (c-前) ALLOWED_SCOPE 域约束：fail-closed，与 engine.run 同口径
        _assert_target_in_scope(url, "url")

        from vulnclaw.core.utils import REDACT_MASK, redact_secrets

        #: 值级凭据键（大小写不敏感）：redact_secrets 是内容级（匹配
        #: "authorization: bearer ..." 拼接形态），而 MCP 入参里键值分离，
        #: 纯内容级匹配对 {"Authorization": "Bearer x"} 漏检 ⇒ 键级白名单兜底。
        _CRED_HEADER_KEYS = ("authorization", "cookie", "set-cookie", "proxy-authorization",
                             "x-api-key", "api-key")
        redacted_headers = {}
        for k, v in (headers_in or {}).items():
            v_s = redact_secrets(str(v))
            if str(k).strip().lower() in _CRED_HEADER_KEYS:
                v_s = REDACT_MASK if v_s.strip() else v_s
            redacted_headers[str(k)] = v_s

        # (c) 五道出站闸：与 http_client._http2_request 的调用顺序逐字一致
        #     （http_client.py:789-793）——kill switch → egress → ssrf → budget → 解析钉。
        from vulnclaw.core.http_client import (
            EgressBlockError,
            HTTPX_AVAILABLE,
            KillSwitchError,
            SSRFGuardError,
            _http2_request,
            check_egress,
            check_kill_switch,
            check_request_budget,
            check_ssrf,
            verify_ssrf_resolution_pin,
        )
        gates = (
            ("kill_switch", check_kill_switch),
            ("egress", check_egress),
            ("ssrf", check_ssrf),
            ("budget", check_request_budget),
            ("ssrf_pin", verify_ssrf_resolution_pin),
        )
        for gate_name, gate_fn in gates:
            try:
                gate_fn(url)
            except (KillSwitchError, EgressBlockError, SSRFGuardError) as exc:
                _probe_ledger(url, "denied", f"http_probe blocked by {gate_name}: {exc}")
                logger.warning(f"MCP http.probe 被 {gate_name} 拦截（未发出请求）: {url} — {exc}")
                return _reply({
                    "enabled": True,
                    "sent": False,
                    "blocked_by": gate_name,
                    "error": str(exc),
                    "url": url,
                    "method": method,
                })

        t0 = time.perf_counter()
        result = None
        if HTTPX_AVAILABLE:
            result = await _http2_request(
                method, url, headers=headers_in or None, data=body, timeout=timeout)
        if result is None and not HTTPX_AVAILABLE:
            # httpx 缺失 ⇒ 回退 aiohttp 主链路（utils._http_request 自带 kill switch /
            # scope / egress/ssrf / dedup / breaker / budget 前置闸，同口径）。
            from vulnclaw.core.utils import _http_request

            result = await _http_request(method, url, None, headers_in or None,
                                         timeout, no_retry=True, data=body)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)

        if result is None:
            # HTTP/2 路径对"失败"统一返回 None（网络错 / 重定向落点被 event hook 拦等）。
            _probe_ledger(url, "denied", "http_probe request_failed（传输层无响应）")
            return _reply({
                "enabled": True,
                "sent": True,
                "status": 0,
                "error": "request_failed_or_blocked",
                "message": "请求未获得响应（网络错误，或重定向落点被 scope 钩子拦截）。",
                "url": url,
                "method": method,
                "elapsed_ms": elapsed_ms,
            })

        status, text, raw_headers = result
        text = text if isinstance(text, str) else ("" if text is None else str(text))
        resp_headers: dict = {}
        if isinstance(raw_headers, dict):
            for i, (k, v) in enumerate(raw_headers.items()):
                if i >= 60:
                    resp_headers["__truncated__"] = f"...共 {len(raw_headers)} 个响应头"
                    break
                resp_headers[str(k)] = redact_secrets(str(v))
        limit = _HTTP_PROBE_BODY_LIMIT
        truncated = len(text) > limit
        # (f) 放行也留痕（每次调用落台账）
        _probe_ledger(url, "allowed",
                      f"http_probe {method} → status={status} body={len(text)}B truncated={truncated}")
        logger.info(f"MCP http.probe: {method} {url} → {status} ({len(text)}B, "
                    f"truncated={truncated}) req_headers={redacted_headers}")
        return _reply({
            "enabled": True,
            "sent": True,
            "url": url,
            "method": method,
            "request_headers_redacted": redacted_headers,
            "status": int(status or 0),
            "response_headers": resp_headers,
            "body": text[:limit],
            "body_bytes": len(text),
            "truncated": truncated,
            "elapsed_ms": elapsed_ms,
        })

    async def _tool_hypothesis_create(self, args: dict) -> dict:
        """hypothesis.create：外部 agent 提交漏洞假设 → 待复核台账（JSONL 文件接力）。

        MCP 是独立进程拿不到 orchestrator 实例 ⇒ 不能直接调 `_pending_review_add`；
        改为追加一行到 `agent_hypotheses.jsonl`（与 policy_ledger.jsonl 同目录），
        字段口径与 pending_review/build_entry 对齐（kind="finding"、
        reason="agent_hypothesis"、extra.source="mcp_agent"）。
        **落台账前不验证**：假设由既有验证层/人工复核定真伪，绝不直接进 findings/报告。
        消费侧（扫描报告阶段读取该文件）由主流程接线——本工具只做接收+校验+落盘。
        """
        def _reply(payload: dict) -> dict:
            return {"content": [{"type": "text",
                                 "text": json.dumps(payload, ensure_ascii=False)}]}

        if not bool(settings.mcp_hypothesis_enabled):
            return _reply({
                "enabled": False,
                "accepted": False,
                "error": "hypothesis_disabled",
                "message": "hypothesis.create 已关闭（MCP_HYPOTHESIS_ENABLED=0）。",
                "how_to_enable": "设置环境变量 MCP_HYPOTHESIS_ENABLED=1（默认即开）。",
            })

        url_raw = str(args.get("url") or "").strip()
        if not url_raw:
            raise MCPInvalidParams("url 参数不能为空")
        url = _normalize_target_url(url_raw, "url")
        vuln_type = str(args.get("vuln_type") or "").strip()
        if not vuln_type:
            raise MCPInvalidParams("vuln_type 参数不能为空")
        scan_id = str(args.get("scan_id") or "").strip()
        if scan_id:
            # 与 finding.review（P0-4）同款修法：scan_id 参与路径语义前必须过
            # 安全文件名片段校验；`../../pwned` 一类路径穿越 fail-closed 拒绝。
            from vulnclaw.core.utils import validate_safe_filename_fragment

            validate_safe_filename_fragment(scan_id, field="scan_id")
        payload = str(args.get("payload") or "")[:_HYPOTHESIS_TEXT_LIMIT]
        rationale = str(args.get("rationale") or "")[:_HYPOTHESIS_TEXT_LIMIT]
        param = str(args.get("param") or "")[:200]
        try:
            confidence = (float(args.get("confidence"))
                          if args.get("confidence") is not None else None)
        except (TypeError, ValueError):
            confidence = None
        if confidence is not None and not 0.0 <= confidence <= 1.0:
            raise MCPInvalidParams("confidence 必须在 0~1 之间")

        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "hypothesis_id": uuid.uuid4().hex[:12],
            "kind": "finding",
            "reason": "agent_hypothesis",
            "scan_id": scan_id,
            "url": url,
            "param": param,
            "vuln_type": vuln_type,
            "payload": payload,
            "rationale": rationale,
            "confidence": confidence,
            "extra": {
                "source": "mcp_agent",
                "payload": payload,
                "rationale": rationale,
            },
            "note": "假设进待复核队列，由下一次扫描的报告阶段消费；落台账前不验证。",
        }
        path = _agent_hypotheses_path()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError as exc:
            raise RuntimeError(f"假设台账写入失败: {exc}")
        logger.info(f"MCP hypothesis.create: {vuln_type} @ {url} → {entry['hypothesis_id']}")
        return _reply({
            "ok": True,
            "accepted": True,
            "hypothesis_id": entry["hypothesis_id"],
            "ledger": str(path),
            "note": "假设进待复核队列，由下一次扫描的报告阶段消费；本工具不做验证、绝不直接进 findings/报告。",
            "entry": entry,
        })

    @staticmethod
    def _success_response(req_id: Any, result: Any) -> dict:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error_response(req_id: Any, code: int, message: str) -> dict:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


class MCPStdioServer:
    """MCP stdio 传输层：stdin 读取 JSON-RPC 请求，stdout 写入响应。

    与 VS Code / Cursor 的 MCP 客户端通过 stdin/stdout 通信。
    """

    def __init__(self, event_bus: Optional[ScanEventBus] = None):
        self._event_bus = event_bus or get_event_bus()
        self._handler = MCPJsonRpcHandler(self._event_bus)
        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None
        self._writer_lock = asyncio.Lock()
        # 暴露工具注册表（委托给 handler），便于外部/测试直接查询可用工具
        self._tools = self._handler._tools

    async def run(self) -> None:
        logger.info("MCP Server 已启动（stdio 模式），等待客户端连接...")

        try:
            await self._read_loop()
        except asyncio.CancelledError:
            logger.info("MCP Server 收到取消信号")
        except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.error(f"MCP Server 异常退出: {exc}\n{traceback.format_exc()}")

    async def _read_loop(self) -> None:
        """逐行读取 stdin 上的 JSON-RPC 请求。

        Windows 的 ProactorEventLoop 不支持 connect_read_pipe 读取匿名管道
        （会抛 _ProactorReadPipeTransport 异常，导致外部 AI 客户端接不上），
        因此统一用后台线程阻塞读 stdin，跨平台行为一致。
        """
        loop = asyncio.get_running_loop()
        stdin = sys.stdin
        buffer = b""

        while True:
            try:
                line = await loop.run_in_executor(None, stdin.buffer.readline)
            except (OSError, ValueError, asyncio.IncompleteReadError):
                break

            if not line:
                break

            buffer += line
            try:
                data = buffer.decode("utf-8")
                if not data.strip():
                    buffer = b""
                    continue
                request = json.loads(data)
                buffer = b""
                response = await self._handler.handle_request(request)
                if response:
                    self._write_response(response)
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                # 2026-10-03 修 P1-1（stdio 一帧坏数据后永久失聪）：
                # 旧代码 `except json.JSONDecodeError: continue` **不清 buffer**（只有成功分支
                # 与其它异常分支清）⇒ 坏帧的残余字节永久留在 buffer 里，之后每个好帧都被拼在
                # 残余字节后继续解析失败。实测喂 [good, garbage, good] 只回1 个响应，
                # 后两帧被静默丢弃、客户端只见超时、日志都不写。触发条件很现实：
                # `_run_quietly` 只隔离被 await 的协程，其它线程/子进程/atexit 往 fd 1
                # 写一行就够，而 stdio 是默认主传输。
                # 现在：坏帧同样清空 buffer + warning 留痕，绝不留残余字节。
                logger.warning(
                    f"MCP stdio 收到无法解析的帧（已丢弃 {len(buffer)} 字节，"
                    f"不清 buffer 会导致后续帧永久失聪）: {type(exc).__name__}: {exc}"
                )
                buffer = b""
                continue
            except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                logger.error(f"消息处理异常: {exc}")
                buffer = b""

    def _write_response(self, response: dict) -> None:
        """同步写 stdout 并立即 flush（MCP 响应量小，同步写最可靠）。"""
        try:
            data = json.dumps(response, ensure_ascii=False) + "\n"
            sys.stdout.buffer.write(data.encode("utf-8"))
            sys.stdout.buffer.flush()
        except (OSError, ConnectionResetError, AttributeError) as exc:
            logger.error(f"写入响应失败: {exc}")


# ============================================================
# HTTP 传输层（远程接入；默认只听本机）
# ============================================================

# 视为"本机"的地址：外网物理不可达，允许免鉴权
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "::"}

# 请求体上限：JSON-RPC 调用体本就很小，超限直接拒绝
MAX_BODY_BYTES = 512 * 1024

# 鉴权失败封禁：连续失败达上限后临时拉黑（暴力破解本就无效，主要为降噪并压缩探测面）
MAX_AUTH_FAILURES = 5
AUTH_BLOCK_SECONDS = 900  # 15 分钟
# 追踪表上限：防止海量伪造 IP 把内存撑爆
_MAX_TRACKED_IPS = 10000

# ===== 入侵检测（IDS）=====

# 渐进封禁阶梯：第 n 次触发封禁时的时长（秒）；超出列表长度即永久封禁
# 15 分钟 → 1 小时 → 1 天 → 7 天 → 永久
BAN_LADDER_SECONDS = (900, 3600, 86400, 604800)

# 正常的 MCP 客户端只会访问这两个路径；访问其它路径 = 探测行为
ALLOWED_PATHS = ("/mcp", "/healthz")

# 已知攻击/扫描工具的 User-Agent 特征（不含 curl / python-requests 这类通用客户端，避免误伤自己）
SCANNER_UA_PATTERNS = (
    "sqlmap", "nmap", "masscan", "nikto", "dirbuster", "gobuster", "ffuf",
    "wpscan", "acunetix", "nessus", "openvas", "metasploit", "havij",
    "w3af", "arachni", "zgrab", "shodan", "censys", "zmap", "brutex",
)

# 洪泛阈值：窗口期内请求数上限（正常 AI 客户端远低于此，自动化工具会瞬间突破）
FLOOD_WINDOW_SECONDS = 10
FLOOD_MAX_REQUESTS = 60

# 永久封禁的哨兵值
BAN_FOREVER = float("inf")


class BanList:
    """IP 封禁表：渐进升级 + 永久封禁 + 落盘持久化。

    设计取舍——不一击永久：手滑打错密码是常态，直接永久会把使用者自己锁死。
    因此采用阶梯：反复违规逐步加码，累计到阈值才永久。
    但"路径探测"和"已知攻击工具 UA"这两类是**零容忍**信号（正常客户端绝不会触发），
    命中即永久，不做阶梯。
    """

    def __init__(self, path: Optional[str] = None):
        if path:
            from pathlib import Path as _Path

            self._path = _Path(path)
        else:
            from vulnclaw.config import PROJECT_CACHE_DIR

            self._path = __import__("pathlib").Path(PROJECT_CACHE_DIR) / "mcp_banned.json"
        self._permanent: dict = {}   # ip -> {"reason":..., "at":...}
        self._temporary: dict = {}   # ip -> {"until":..., "reason":...}
        self._strikes: dict = {}     # ip -> 累计违规次数
        self._load()

    # ---------- 持久化 ----------
    def _load(self) -> None:
        try:
            if self._path.is_file():
                data = json.loads(self._path.read_text(encoding="utf-8"))
                self._permanent = data.get("permanent") or {}
                self._temporary = data.get("temporary") or {}
                self._strikes = data.get("strikes") or {}
        except Exception:  # noqa: BLE001
            logger.warning("封禁表读取失败，按空表启动")

    def _save(self) -> None:
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._path.write_text(
                json.dumps(
                    {"permanent": self._permanent, "temporary": self._temporary, "strikes": self._strikes},
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"封禁表写入失败: {exc}")

    # ---------- 查询 ----------
    def remaining(self, ip: str) -> float:
        """剩余封禁秒数；0=未封禁，inf=永久。"""
        if ip in self._permanent:
            return BAN_FOREVER
        entry = self._temporary.get(ip)
        if not entry:
            return 0.0
        left = float(entry.get("until", 0)) - time.time()
        if left <= 0:
            self._temporary.pop(ip, None)
            self._save()
            return 0.0
        return left

    def strikes(self, ip: str) -> int:
        return int(self._strikes.get(ip, 0))

    # ---------- 处置 ----------
    def strike(self, ip: str, reason: str) -> float:
        """记录一次违规，按阶梯升级封禁。返回本次封禁时长（inf=永久）。"""
        if not ip:
            return 0.0
        count = self.strikes(ip) + 1
        self._strikes[ip] = count

        if count > len(BAN_LADDER_SECONDS):
            duration = BAN_FOREVER
            self._permanent[ip] = {"reason": reason, "at": time.time(), "strikes": count}
            self._temporary.pop(ip, None)
            logger.warning(f"🚫 [IDS] {ip} 累计 {count} 次违规 → **永久封禁**（{reason}）")
        else:
            duration = float(BAN_LADDER_SECONDS[count - 1])
            self._temporary[ip] = {"until": time.time() + duration, "reason": reason}
            logger.warning(f"🚫 [IDS] {ip} 第 {count} 次违规 → 封禁 {int(duration)}s（{reason}）")
        self._save()
        return duration

    def ban_forever(self, ip: str, reason: str) -> None:
        """立即永久封禁（用于零容忍信号）。"""
        if not ip:
            return
        self._strikes[ip] = max(self.strikes(ip), len(BAN_LADDER_SECONDS) + 1)
        self._permanent[ip] = {"reason": reason, "at": time.time(), "strikes": self.strikes(ip)}
        self._temporary.pop(ip, None)
        logger.warning(f"🚫 [IDS] {ip} 命中零容忍规则 → **永久封禁**（{reason}）")
        self._save()

    def unban(self, ip: str) -> bool:
        removed = bool(self._permanent.pop(ip, None) or self._temporary.pop(ip, None))
        if ip in self._strikes:
            self._strikes.pop(ip, None)
            removed = True
        if removed:
            self._save()
        return removed

    def clear(self) -> int:
        count = len(set(self._permanent) | set(self._temporary))
        self._permanent.clear()
        self._temporary.clear()
        self._strikes.clear()
        self._save()
        return count

    def snapshot(self) -> dict:
        now = time.time()
        return {
            "path": str(self._path),
            "permanent": {ip: dict(v) for ip, v in self._permanent.items()},
            "temporary": {
                ip: {"seconds_left": int(float(v.get("until", 0)) - now), "reason": v.get("reason")}
                for ip, v in self._temporary.items()
                if float(v.get("until", 0)) > now
            },
            "strikes": dict(self._strikes),
        }


def generate_mcp_token() -> str:
    """生成强随机 token（32 字节 URL-safe，约 43 字符）。"""
    return secrets.token_urlsafe(32)


def is_local_host(host: str) -> bool:
    return (host or "").strip().lower() in LOCAL_HOSTS


class MCPHttpServer:
    """MCP HTTP 传输层（JSON-RPC over POST）。

    安全设计（默认零暴露）：
      * 默认只监听 127.0.0.1 —— 外网物理不可达
      * 监听非本机地址时**强制**要求 token（run_mcp_http 与 CLI 双重闸门）
      * token 校验用 hmac.compare_digest 恒定时间比较，防时序侧信道
      * 鉴权失败统一 401 且不泄露原因（不提示 token 错在哪）
      * 请求体 512KB 上限，超限直接拒绝
      * 危险操作仍受 danger_guard 第二道锁控制（即便 token 泄露也打不出利用）
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8765,
        token: Optional[str] = None,
        event_bus: Optional[ScanEventBus] = None,
        allow_ips: Optional[list] = None,
        trust_proxy: bool = False,
        max_failures: int = MAX_AUTH_FAILURES,
        block_seconds: int = AUTH_BLOCK_SECONDS,
        banlist: Optional[BanList] = None,
    ):
        self._host = host
        self._port = port
        self._token = (token or "").strip()
        self._handler = MCPJsonRpcHandler(event_bus or get_event_bus())
        self._runner: Optional[web.AppRunner] = None
        self._banlist = banlist if banlist is not None else BanList()
        self._requests: dict = {}  # ip -> 请求时间戳队列（洪泛检测）

        # IP 白名单（CIDR 或单个 IP）；为空表示不限制
        self._allow_networks: list = []
        for entry in allow_ips or []:
            try:
                self._allow_networks.append(ipaddress.ip_network(str(entry).strip(), strict=False))
            except ValueError as exc:
                raise ValueError(f"非法 --allow-ip 条目: {entry}（{exc}）")

        # 反向代理后的真实 IP：默认不信任 XFF，否则任何人都能伪造头绕过白名单
        self._trust_proxy = bool(trust_proxy)
        self._max_failures = max(1, int(max_failures))
        self._block_seconds = max(1, int(block_seconds))
        self._failures: dict = {}   # ip -> [失败时间戳...]（仅用于累计连续失败，封禁由 BanList 管）

    @property
    def requires_auth(self) -> bool:
        return bool(self._token)

    # ---------- 访问控制 ----------

    def _client_ip(self, request: web.Request) -> str:
        """取客户端 IP。只有显式 --trust-proxy 才采信 X-Forwarded-For。"""
        if self._trust_proxy:
            forwarded = request.headers.get("X-Forwarded-For", "")
            if forwarded:
                return forwarded.split(",")[0].strip() or (request.remote or "")
        return request.remote or ""

    def _ip_allowed(self, ip: str) -> bool:
        if not self._allow_networks:
            return True
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        for net in self._allow_networks:
            if addr.version == net.version and addr in net:
                return True
        return False

    def _blocked_for(self, ip: str) -> float:
        """剩余封禁秒数（0=未封禁，inf=永久）。"""
        return self._banlist.remaining(ip)

    @staticmethod
    def _retry_after(remaining: float) -> int:
        """把"剩余封禁秒数"转成 429 的 Retry-After 头值。**必须特判永久封禁**。

        历史缺陷（2026-10-03，由 `TestMCPHttpTransportSecurity` 命中）：封禁判定
        曾在 middleware 与 `_handle_rpc` 各写一份，只有 middleware 特判了
        `BAN_FOREVER`。而 `_blocked_for` 对永久封禁返回 `float("inf")`，
        `int(inf)` 抛 OverflowError ⇒ 任何被**永久**封禁的 IP（"已知扫描器 UA"
        与"路径探测"两条零容忍策略命中即永久）走到 `_handle_rpc` 会炸 500，
        而不是预期的 429。两处共用本函数以免再次漂移。
        """
        return 86400 if remaining == BAN_FOREVER else int(remaining) + 1

    def _record_failure(self, ip: str) -> None:
        """累计连续失败；达到阈值才升级封禁（避免手滑打错两次就被永久拉黑）。"""
        if not ip:
            return
        now = time.time()
        # 只保留窗口内的失败记录
        attempts = [t for t in self._failures.get(ip, []) if now - t < self._block_seconds]
        attempts.append(now)
        self._failures[ip] = attempts

        if len(attempts) >= self._max_failures:
            self._failures.pop(ip, None)
            self._banlist.strike(ip, f"连续 {len(attempts)} 次鉴权失败")

        # 内存兜底：超过上限时清掉最旧的一半
        if len(self._failures) > _MAX_TRACKED_IPS:
            for key in sorted(self._failures, key=lambda k: self._failures[k][-1])[:_MAX_TRACKED_IPS // 2]:
                self._failures.pop(key, None)

    def _clear_failures(self, ip: str) -> None:
        self._failures.pop(ip, None)

    # ---------- 入侵检测 ----------

    def _is_flooding(self, ip: str) -> bool:
        if not ip:
            return False
        now = time.time()
        window = self._requests.setdefault(ip, deque())
        window.append(now)
        while window and now - window[0] > FLOOD_WINDOW_SECONDS:
            window.popleft()

        if len(self._requests) > _MAX_TRACKED_IPS:
            for key in list(self._requests)[:_MAX_TRACKED_IPS // 2]:
                self._requests.pop(key, None)

        return len(window) > FLOOD_MAX_REQUESTS

    @staticmethod
    def _reject(status: int, message: str, retry_after: int = 0) -> web.Response:
        headers = {"Retry-After": str(retry_after)} if retry_after else None
        return web.json_response({"error": message}, status=status, headers=headers)

    def _security_middleware(self):
        """统一安全中间件：封禁 → 攻击工具 UA → 路径探测 → 洪泛。

        正常 MCP 客户端只会 POST /mcp（偶尔 GET /healthz），
        因此"访问其它路径"和"带扫描器 UA"是零容忍信号，直接永久封禁。
        """

        @web.middleware
        async def middleware(request: web.Request, handler):
            ip = self._client_ip(request)

            # 1) 已封禁
            left = self._banlist.remaining(ip)
            if left > 0:
                return self._reject(429, "Too many requests", self._retry_after(left))

            # 2) 已知攻击/扫描工具特征（零容忍）
            ua = (request.headers.get("User-Agent") or "").lower()
            for pattern in SCANNER_UA_PATTERNS:
                if pattern in ua:
                    self._banlist.ban_forever(ip, f"攻击工具特征 UA: {pattern}")
                    return self._reject(403, "Forbidden")

            # 3) 路径探测（零容忍）：正常客户端不会去试 /admin、/.env 之类的路径
            if request.path not in ALLOWED_PATHS:
                self._banlist.ban_forever(ip, f"探测非服务路径: {request.path}")
                return self._reject(403, "Forbidden")

            # 4) 洪泛
            if self._is_flooding(ip):
                self._banlist.strike(ip, "请求频率异常（疑似自动化洪泛）")
                return self._reject(429, "Too many requests", FLOOD_WINDOW_SECONDS)

            return await handler(request)

        return middleware

    def _authorized(self, request: web.Request) -> bool:
        if not self._token:
            return True  # 仅本机模式允许免鉴权
        auth = request.headers.get("Authorization", "")
        presented = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        if not presented:
            return False
        return hmac.compare_digest(presented, self._token)

    async def _handle_rpc(self, request: web.Request) -> web.Response:
        ip = self._client_ip(request)

        # 1) 封禁检查（优先于一切，不透露任何校验细节）
        remaining = self._blocked_for(ip)
        if remaining > 0:
            return web.json_response(
                {"jsonrpc": "2.0", "error": {"code": -32029, "message": "Too many requests"}},
                status=429,
                headers={"Retry-After": str(self._retry_after(remaining))},
            )

        # 2) IP 白名单
        if not self._ip_allowed(ip):
            logger.warning(f"MCP HTTP: 拒绝非白名单来源 {ip}")
            return web.json_response(
                {"jsonrpc": "2.0", "error": {"code": -32003, "message": "Forbidden"}},
                status=403,
            )

        # 3) token 校验
        if not self._authorized(request):
            self._record_failure(ip)
            logger.warning(f"MCP HTTP 鉴权失败（来源 {ip}）")
            return web.json_response(
                {"jsonrpc": "2.0", "error": {"code": -32001, "message": "Unauthorized"}},
                status=401,
            )
        self._clear_failures(ip)

        try:
            body = await request.json()
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return web.json_response(
                {"jsonrpc": "2.0", "error": {"code": -32700, "message": "Parse error"}},
                status=400,
            )
        if not isinstance(body, dict):
            return web.json_response(
                {"jsonrpc": "2.0", "error": {"code": -32600, "message": "Invalid Request"}},
                status=400,
            )

        result = await self._handler.handle_request(body)
        # aiohttp 的 json_response 不支持 ensure_ascii；工具描述含中文，需保留原文
        return web.Response(
            text=json.dumps(result, ensure_ascii=False),
            content_type="application/json",
        )

    async def _handle_healthz(self, request: web.Request) -> web.Response:
        """探活端点（不泄露 token，仅告知是否需要鉴权）。"""
        return web.json_response({"status": "ok", "auth_required": self.requires_auth})

    def make_app(self) -> web.Application:
        app = web.Application(
            client_max_size=MAX_BODY_BYTES,
            middlewares=[self._security_middleware()],
        )
        app.router.add_post("/mcp", self._handle_rpc)
        app.router.add_get("/healthz", self._handle_healthz)
        return app

    @property
    def actual_port(self) -> int:
        """实际监听端口（--port 0 时由系统分配，启动后才有意义）。"""
        return getattr(self, "_actual_port", self._port)

    async def run(self) -> None:
        self._runner = web.AppRunner(self.make_app())
        await self._runner.setup()
        site = web.TCPSite(self._runner, self._host, self._port)
        await site.start()

        # --port 0 时由系统分配随机端口，回填真实值便于打印与配置生成
        self._actual_port = self._port
        try:
            server = getattr(site, "_server", None)
            if server is not None and getattr(server, "sockets", None):
                self._actual_port = server.sockets[0].getsockname()[1]
        except Exception:  # noqa: BLE001
            audit_suppressed()

        scope = "本机（外网不可达）" if is_local_host(self._host) else "外部网络"
        logger.info(f"MCP HTTP Server 已启动: http://{self._host}:{self.actual_port}/mcp")
        logger.info(f"   监听范围: {scope} | 鉴权: {'开启（token 校验）' if self.requires_auth else '关闭'}")
        if self._allow_networks:
            logger.info(f"   IP 白名单: {', '.join(str(n) for n in self._allow_networks)}")
        if not is_local_host(self._host):
            logger.warning("⚠️ 监听非本机地址：请确保 token 足够强，并走加密通道（HTTPS / SSH 隧道）")

        try:
            while True:
                await asyncio.sleep(3600)
        except asyncio.CancelledError:
            audit_suppressed()
        finally:
            await self._runner.cleanup()


async def run_mcp_http(
    host: str = "127.0.0.1",
    port: int = 8765,
    token: Optional[str] = None,
    with_worker: bool = True,
    allow_ips: Optional[list] = None,
    trust_proxy: bool = False,
) -> None:
    """启动 MCP HTTP Server。

    安全闸门：监听非本机地址却没给 token 时直接拒绝启动——不允许裸奔上网。
    """
    if not is_local_host(host) and not (token or "").strip():
        raise ValueError(
            "拒绝启动：监听非本机地址（host=%s）必须提供 token。"
            "请用 --mcp-token 指定或 --mcp-token-file 从文件读取；"
            "也可以保持默认 127.0.0.1（本机模式免鉴权）。" % host
        )

    bus = get_event_bus()
    server = MCPHttpServer(
        host=host,
        port=port,
        token=token,
        event_bus=bus,
        allow_ips=allow_ips,
        trust_proxy=trust_proxy,
    )

    tasks = [asyncio.create_task(server.run())]
    if with_worker:
        tasks.append(asyncio.create_task(scan_worker(event_bus=bus)))

    try:
        _done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.wait(pending)
    except asyncio.CancelledError:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


# ============================================================
# 客户端配置生成（一键接入）
# ============================================================

MCP_CLIENT_PROFILES = {
    "cursor": {
        "label": "Cursor",
        "config_path": "~/.cursor/mcp.json",
    },
    "claude-desktop": {
        "label": "Claude Desktop",
        "config_path": (
            "~/Library/Application Support/Claude/claude_desktop_config.json (macOS) 或 "
            "%APPDATA%\\Claude\\claude_desktop_config.json (Windows)"
        ),
    },
    "generic": {
        "label": "通用 MCP 客户端",
        "config_path": "由客户端决定——把下面的 mcpServers 片段粘进它的配置里",
    },
}


def build_mcp_server_entry(
    mode: str = "stdio",
    cwd: Optional[str] = None,
    python_path: Optional[str] = None,
    http_url: Optional[str] = None,
    token: Optional[str] = None,
) -> dict:
    """生成单个 MCP server 的配置条目。"""
    if mode == "http":
        if not http_url:
            raise ValueError("http 模式必须提供 http_url")
        entry: dict = {"type": "http", "url": http_url}
        entry["headers"] = {"Authorization": f"Bearer {token}" if token else "Bearer <TOKEN>"}
        return entry

    entry = {
        "command": python_path or sys.executable or "python",
        "args": ["-m", "vulnclaw.core.mcp_server"],
    }
    if cwd:
        entry["cwd"] = cwd
    entry["env"] = {"PYTHONIOENCODING": "utf-8"}
    return entry


def build_mcp_client_config(
    client: str = "generic",
    mode: str = "stdio",
    cwd: Optional[str] = None,
    python_path: Optional[str] = None,
    http_url: Optional[str] = None,
    token: Optional[str] = None,
) -> dict:
    """生成完整客户端配置（mcpServers 结构），可直接粘贴或写入。"""
    if client not in MCP_CLIENT_PROFILES:
        raise ValueError(f"未知客户端: {client}（可选: {', '.join(MCP_CLIENT_PROFILES)}）")
    return {
        "mcpServers": {
            "vulnclaw": build_mcp_server_entry(mode, cwd, python_path, http_url, token)
        }
    }


async def scan_worker(event_bus: Optional[ScanEventBus] = None) -> None:
    """后台扫描 Worker：消费事件总线中的 scan.start 事件并执行扫描。

    通过事件总线与 MCP Server 解耦，不直接依赖 scan_main.py 或 orchestrator.py。
    实际扫描逻辑通过 import 延迟加载，避免启动时的循环依赖。
    """
    bus = event_bus or get_event_bus()
    logger.info("Scan Worker 已启动，等待扫描任务...")

    while True:
        try:
            event = await bus.consume()
        except asyncio.CancelledError:
            logger.info("Scan Worker 收到取消信号")
            break

        if event.get("type") != "scan.start":
            continue

        scan_id = event["scan_id"]
        target = event["target"]
        max_tasks = event.get("max_tasks")
        initial_qps = event.get("initial_qps")

        logger.info(f"Scan Worker 开始执行扫描: {scan_id} → {target}")

        # 排队期间被 scan.stop 取消的任务直接跳过，不再启动
        pre = await bus.get_job(scan_id)
        if pre is not None and pre.status == ScanStatus.CANCELLED:
            logger.info(f"Scan Worker 跳过已取消任务: {scan_id}")
            continue

        try:
            from vulnclaw.core.utils import shared_session_lease

            # 2026-10-03 租约用法：本处是**最长持有者**（整轮扫描），
            # 原 `finally: close_shared_session()` 会与并发 tools/call 互相关闭。
            async with shared_session_lease(target) as session:
                from vulnclaw.ai.v100 import run_v100_scan
                scan_task = asyncio.create_task(run_v100_scan(
                    target=target,
                    session=session,
                    max_tasks=max_tasks,
                    initial_qps=initial_qps,
                ))
                # 2026-10-03 修竞态：此前是无条件回写 RUNNING，若在
                # `get_shared_session`（含 await）期间 `scan.stop` 已把状态置
                # CANCELLED，这里会**覆盖回 RUNNING** ⇒ 用户明确要求停止却继续
                # 跑完全程（真实发包 + 真实 LLM 花费），且调用方只看到 "cancelling"。
                # 改为"原子置位"：交给 update_job 在锁内判CANCELLED 终态。
                started = await bus.update_job(
                    scan_id,
                    status=ScanStatus.RUNNING,
                    started_at=time.time(),
                    _task=scan_task,
                    _guard_cancel=True,
                )
                if not started:
                    # 期间已被取消：撤掉刚建的任务并退出，不要空跑
                    scan_task.cancel()
                    logger.info(f"Scan Worker 启动前检测到取消，放弃执行: {scan_id}")
                    continue
                report = await scan_task

            findings = report.get("vulnerabilities", report.get("findings", [])) if isinstance(report, dict) else []

            await bus.update_job(
                scan_id,
                status=ScanStatus.COMPLETED,
                progress=100,
                findings=findings,
                completed_at=time.time(),
            )
            logger.info(f"Scan Worker 扫描完成: {scan_id}，发现 {len(findings)} 个漏洞")

        except asyncio.CancelledError:
            logger.info(f"Scan Worker 扫描已取消: {scan_id}")
            await bus.update_job(
                scan_id,
                status=ScanStatus.CANCELLED,
                completed_at=time.time(),
            )

        except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.error(f"Scan Worker 扫描失败: {scan_id} - {exc}\n{traceback.format_exc()}")
            await bus.update_job(
                scan_id,
                status=ScanStatus.FAILED,
                error=str(exc),
                completed_at=time.time(),
            )


async def run_mcp_server(with_worker: bool = True) -> None:
    """启动 MCP Server 及后台 Scan Worker。

    Args:
        with_worker: 是否同时启动后台扫描 Worker（默认 True）
    """
    bus = get_event_bus()
    server = MCPStdioServer(event_bus=bus)

    tasks = [asyncio.create_task(server.run())]

    if with_worker:
        tasks.append(asyncio.create_task(scan_worker(event_bus=bus)))

    try:
        # stdio 关闭（客户端断开）即视为服务结束：
        # scan_worker 是无限循环，若用 gather 等待会导致进程在客户端断开后仍挂起不退出。
        _done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.wait(pending)
    except asyncio.CancelledError:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


def main() -> None:
    """MCP Server 入口（供 CLI 或直接调用）"""
    try:
        asyncio.run(run_mcp_server())
    except KeyboardInterrupt:
        logger.info("MCP Server 已停止")
    except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.error(f"MCP Server 启动失败: {exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()