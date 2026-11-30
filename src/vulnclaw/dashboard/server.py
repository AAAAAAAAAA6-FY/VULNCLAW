# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Sprint 4 模块 5：实时监控 Dashboard。

FastAPI + WebSocket 实现：
- REST API: 获取扫描状态、漏洞列表、DAG 节点进度
- WebSocket: 实时推送扫描进度（延迟 < 1s）
- 静态文件: Vue.js 单页应用

启动: python -m dashboard.server --port 8080
"""
import asyncio
import hashlib
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from vulnclaw.core.logger import logger
from enum import Enum
from vulnclaw.core.settings import PROJECT_CACHE_DIR, settings
from vulnclaw.core.interop import import_any, to_native_findings, resolve_format

_WEBHOOK_PAYLOAD_MAX = 5 * 1024 * 1024


class ScanEvent(str, Enum):
    """PGEN-EVENT: 状态总线事件类型——对齐 PentAGI 10 类事件模型
    (Flow/Task/AgentLog/TerminalLog/SearchLog/VectorStoreLog/ToolCallLog/Screenshot/AssistantLog/MessageLog)。

    VULNCLAW 本地无 Docker 终端/截图场景，terminal_log/screenshot 保留占位便于未来对齐；
    其余类型为扫描链路（ReAct 思考、工具调用、记忆读写、情报查询）按类型推送，TUI/Web/Tauri 共用。
    """
    FLOW = "flow"
    TASK = "task"
    AGENT_LOG = "agent_log"
    TERMINAL_LOG = "terminal_log"
    SEARCH_LOG = "search_log"
    VECTOR_STORE_LOG = "vector_store_log"
    TOOL_CALL_LOG = "tool_call_log"
    SCREENSHOT = "screenshot"
    ASSISTANT_LOG = "assistant_log"
    MESSAGE_LOG = "message_log"


_bus: Optional["DashboardServer"] = None


def set_event_bus(bus: "DashboardServer") -> None:
    """PGEN-EVENT: 注入全局状态总线实例（DashboardServer.start 时调用）。"""
    global _bus
    _bus = bus


async def emit_event(event_type: str, payload: Dict) -> None:
    """PGEN-EVENT: 扫描链路发射事件到状态总线。

    无 bus 实例（Dashboard 未启动）时静默 no-op，绝不阻塞/影响主扫描流程
    （对齐审计增强项"增强项绝不影响主流程"原则）。
    """
    if _bus is None:
        return
    try:
        await _bus.broadcast_event(event_type, payload)
    except Exception:  # noqa: BLE001
        pass


class DashboardServer:
    """FastAPI Dashboard 服务器。

    提供 REST API + WebSocket 实时推送。
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8080,
        redis_url: str = "redis://localhost:6379/0",
        prefix: str = "vulnclaw",
    ):
        """初始化 Dashboard 服务器。

        Args:
            host: 监听地址。
            port: 监听端口。
            redis_url: Redis 连接 URL（读取扫描状态）。
            prefix: Redis Key 前缀。
        """
        self.host = host
        self.port = port
        self._redis_url = redis_url
        self._prefix = prefix
        self._app = None
        self._ws_clients: Set[Any] = set()
        self._ws_queues: Dict[Any, Any] = {}
        self._ws_pumps: Dict[Any, Any] = {}
        self._ws_queue_size = int(settings.dashboard_ws_queue_size or 256)
        self._dropped_events = 0
        self._broadcast_task = None
        self._redis = None
        self._token = settings.dashboard_token or ""
        # Compliance closure (fail-closed): Non-loopback binding must be configured with a token, otherwise **reject startup**——
        # Loopback binding maintains unauthenticated pass-through (local convenience, zero behavior regression), only prompts.
        _loopback = host in ("127.0.0.1", "localhost", "::1")
        if not _loopback and not self._token:
            raise RuntimeError(
                f"⛔ [Dashboard] fail-closed：绑定非回环地址（{host}）时必须配置 "
                "DASHBOARD_TOKEN（.env），否则任何主机都可查看扫描结果并远程发起扫描。"
                "本机使用请改绑 127.0.0.1，或设置 DASHBOARD_TOKEN=xxx")
        if _loopback and not self._token:
            logger.info("📊 [Dashboard] 未配置 DASHBOARD_TOKEN（仅回环绑定、无鉴权）；"
                        "如需对外暴露请先配置 token。")
        # Avoid re-attempting a broken Redis connection on every single
        # broadcast tick; the event loop gets blocked when each attempt
        # spends 1s on TCP RST. Backoff is reset as soon as any attempt
        # succeeds, so recovery is still fast.
        self._redis_backoff_until: float = 0.0
        self._redis_backoff_seconds: float = 10.0
        # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
        self._scan_tasks: Set[asyncio.Task] = set()

        logger.info(f"📊 [Dashboard] 初始化: {host}:{port}")

    def _auth_ok(self, request) -> bool:
        """Token 鉴权：未配置 DASHBOARD_TOKEN 时全部放行（默认回环绑定）；配置后校验 header。"""
        if not self._token:
            return True
        return request.headers.get("X-Dashboard-Token", "") == self._token

    def create_app(self):
        """创建 FastAPI 应用。"""
        from fastapi import Body, FastAPI, Request, WebSocket, WebSocketDisconnect
        from fastapi.staticfiles import StaticFiles
        from fastapi.responses import HTMLResponse, JSONResponse

        app = FastAPI(
            title="VULNCLAW Dashboard",
            version="1.0.0",
            description=(
                "VULNCLAW 实时监控 Dashboard。REST 分组：\n"
                "- api：扫描状态列表、扫描详情、漏洞列表、DAG 进度、Worker 状态、发起扫描（GET/POST /api/*，可选 X-Dashboard-Token 鉴权）；\n"
                "- webhook：入站工具生态 ingestion。\n"
                "POST /api/webhook/ingest 请求体：{\"format\": \"nuclei_jsonl|jsonl|vulnclaw_json|zap_json|sarif|csv|raw_http\", "
                "\"payload\": \"文本\" | <JSON 数组> | <JSON 对象>}；payload 上限 5 MiB。"
            ),
            openapi_tags=[
                {"name": "api", "description": "Dashboard 核心 REST：状态 / 扫描 / 漏洞 / DAG / Worker / 发起扫描"},
                {"name": "webhook", "description": "入站工具生态数据 ingest，把外部 finding 落到 webhook feed 缓存"},
            ],
        )
        self._app = app

        static_dir = Path(__file__).parent / "static"
        if static_dir.exists():
            app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

        # --- REST API ---

        @app.get("/", response_class=HTMLResponse)
        async def index():
            """首页：返回 Vue 单页应用。"""
            index_path = static_dir / "index.html"
            if index_path.exists():
                return index_path.read_text(encoding="utf-8")
            return "<h1>VULNCLAW Dashboard</h1><p>static/index.html not found</p>"

        @app.get("/api/status")
        async def api_status(request: Request):
            """获取集群状态。"""
            if not self._auth_ok(request):
                return JSONResponse({"error": "unauthorized"}, status_code=401)
            return await self._get_cluster_status()

        @app.get("/api/scans")
        async def api_scans(request: Request):
            """获取扫描列表。"""
            if not self._auth_ok(request):
                return JSONResponse({"error": "unauthorized"}, status_code=401)
            return await self._get_scans()

        @app.post("/api/scans")
        async def api_scans_create(request: Request, payload: Dict = Body(default={})):
            """发起新的扫描任务。"""
            if not self._auth_ok(request):
                return JSONResponse({"error": "unauthorized"}, status_code=401)
            return await self._start_scan(payload)

        @app.get("/api/scans/{scan_id}")
        async def api_scan_detail(request: Request, scan_id: str):
            """获取扫描详情。"""
            if not self._auth_ok(request):
                return JSONResponse({"error": "unauthorized"}, status_code=401)
            return await self._get_scan_detail(scan_id)

        @app.get("/api/findings")
        async def api_findings(request: Request, scan_id: str = None):
            """获取漏洞列表。"""
            if not self._auth_ok(request):
                return JSONResponse({"error": "unauthorized"}, status_code=401)
            return await self._get_findings(scan_id)

        @app.get("/api/dag/{scan_id}")
        async def api_dag(request: Request, scan_id: str):
            """获取 DAG 节点状态。"""
            if not self._auth_ok(request):
                return JSONResponse({"error": "unauthorized"}, status_code=401)
            return await self._get_dag_status(scan_id)

        @app.get("/api/workers")
        async def api_workers(request: Request):
            """获取 Worker 状态。"""
            if not self._auth_ok(request):
                return JSONResponse({"error": "unauthorized"}, status_code=401)
            return await self._get_workers()

        @app.get("/health")
        async def health() -> Dict[str, Any]:
            """Health endpoint used by health probes.

            Does NOT require Redis to be up: if Redis is unreachable the
            server itself is still considered live. Callers that need to
            assert Redis readiness should look at /api/status instead.
            """
            cluster = await self._get_cluster_status()
            workers_ok = cluster.get("status") != "redis_unavailable"
            return {
                "status": "ok",
                "service": "dashboard",
                "version": getattr(app, "version", "1.0.0"),
                "redis": "ok" if workers_ok else "unavailable",
                # NOTE: intentionally NOT time.time() here — the ZCode
                # auto-validation API compare uses byte-stable JSON bodies
                # across clients/cases; volatile timestamps would otherwise
                # cascade into spurious "body differs" reports.
                "ping": "pong",
            }

        @app.get("/ready")
        async def ready() -> Dict[str, Any]:
            """Readiness endpoint used by orchestration probes.

            Unlike /health (liveness, always 200 when the process is up),
            /ready asserts that the cluster backend (Redis) is reachable so
            the dashboard can serve real traffic. Returns 200 when ready,
            503 with a reason body when not.
            """
            from fastapi.responses import JSONResponse as _JSONResponse

            cluster = await self._get_cluster_status()
            if cluster.get("status") == "redis_unavailable":
                return _JSONResponse({"status": "not_ready", "reason": "redis_unavailable"},
                                     status_code=503)
            return {
                "status": "ready",
                "service": "dashboard",
                "version": getattr(app, "version", "1.0.0"),
                "redis": "ok",
            }

        @app.get("/metrics")
        async def metrics() -> str:
            """Minimal Prometheus-style metrics endpoint (text/plain)."""
            from fastapi import Response as _Resp

            cluster = await self._get_cluster_status()
            pending = int(cluster.get("pending_tasks", 0) or 0)
            completed = int(cluster.get("completed_tasks", 0) or 0)
            workers = int(len(cluster.get("worker_ids") or ()) if isinstance(
                cluster.get("worker_ids"), (list, tuple, set)) else 0)
            redis_up = 0 if cluster.get("status") == "redis_unavailable" else 1
            body = (
                "# HELP dashboard_workers Number of registered workers.\n"
                "# TYPE dashboard_workers gauge\n"
                f"dashboard_workers {workers}\n"
                "# HELP dashboard_pending_tasks Tasks waiting in queue.\n"
                "# TYPE dashboard_pending_tasks gauge\n"
                f"dashboard_pending_tasks {pending}\n"
                "# HELP dashboard_completed_tasks Completed tasks in result queue.\n"
                "# TYPE dashboard_completed_tasks gauge\n"
                f"dashboard_completed_tasks {completed}\n"
                "# HELP dashboard_redis_up Whether Redis backend is reachable.\n"
                "# TYPE dashboard_redis_up gauge\n"
                f"dashboard_redis_up {redis_up}\n"
            )
            try:
                from vulnclaw.core_modules.metrics import get_metrics as _get_metrics
                from prometheus_client import generate_latest as _gen_latest

                _metrics = _get_metrics()
                if _metrics is not None and getattr(_metrics, "registry", None) is not None:
                    _scanner_text = _gen_latest(_metrics.registry).decode("utf-8")
                    if _scanner_text:
                        body += "\n# --- scanner metrics ---\n" + _scanner_text
            except Exception:  # noqa: BLE001 - Indicator fusion failure must be silently degraded
                pass
            return _Resp(content=body, media_type="text/plain; charset=utf-8")

        @app.post("/api/webhook/ingest", tags=["webhook"])
        async def api_webhook_ingest(request: Request):
            """入站工具生态 ingest：把外部格式 finding 解析并追加到 webhook feed 缓存。

            请求体：``{"format": "...", "payload": "文本" | list | dict}``。
            返回值：``{"accepted", "skipped", "finding_count", "ref"}``。
            """
            if not self._auth_ok(request):
                return JSONResponse({"error": "unauthorized"}, status_code=401)
            try:
                body = await request.json()
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt the main process
                return JSONResponse({"error": "invalid json body"}, status_code=400)
            if not isinstance(body, dict) or "format" not in body or "payload" not in body:
                return JSONResponse({"error": "body 需含 format 与 payload"}, status_code=400)
            fmt = body.get("format")
            payload = body.get("payload")
            text = payload if isinstance(payload, str) else json.dumps(
                payload, ensure_ascii=False, default=str)
            if len(text.encode("utf-8")) > _WEBHOOK_PAYLOAD_MAX:
                return JSONResponse({"error": "payload 超过 5 MiB 上限"}, status_code=413)
            try:
                result = import_any(text, fmt)
            except ValueError:
                return JSONResponse({"error": "未知导入格式: {}".format(fmt)}, status_code=400)
            findings = to_native_findings(result)
            accepted = len(result)
            ts = time.time()
            ref = self._webhook_ref(ts, findings)
            self._append_webhook_feed({
                "ts": ts,
                "format": resolve_format(fmt),
                "accepted": accepted,
                "skipped": int(result.skipped),
                "finding_count": accepted,
                "ref": ref,
                "findings": findings,
            })
            return JSONResponse({
                "accepted": accepted,
                "skipped": int(result.skipped),
                "finding_count": accepted,
                "ref": ref,
            })

        # --- WebSocket ---

        @app.websocket("/ws")
        async def websocket_endpoint(websocket: WebSocket):
            """WebSocket 实时推送端点。"""
            if self._token and websocket.query_params.get("token") != self._token:
                await websocket.close(code=4401)
                return
            await websocket.accept()
            self._ws_clients.add(websocket)
            queue: asyncio.Queue = asyncio.Queue(maxsize=self._ws_queue_size)
            self._ws_queues[websocket] = queue
            self._ws_pumps[websocket] = asyncio.create_task(
                self._ws_pump(websocket, queue))
            logger.info(f"🔌 [Dashboard] WebSocket 客户端连接 (total={len(self._ws_clients)})")

            try:
                while True:
                    data = await websocket.receive_text()
                    if data == "ping":
                        await websocket.send_text("pong")
            except WebSocketDisconnect:
                logger.info(f"🔌 [Dashboard] WebSocket 客户端断开 (total={len(self._ws_clients)})")
            finally:
                self._unregister_ws(websocket)

        return app

    def _unregister_ws(self, websocket: Any) -> None:
        """P1-14：摘除客户端并停止其后台泵（连接断开/异常统一收口）。"""
        self._ws_clients.discard(websocket)
        queue = self._ws_queues.pop(websocket, None)
        pump = self._ws_pumps.pop(websocket, None)
        if queue is not None:
            try:
                queue.put_nowait(None)
            except Exception:  # noqa: BLE001 - No need to handle when the queue is full or closed
                pass
        if pump is not None and not pump.done():
            try:
                if pump is not asyncio.current_task():
                    pump.cancel()
            except RuntimeError:
                pass

    async def _ws_pump(self, websocket: Any, queue: "asyncio.Queue") -> None:
        """P1-14：后台泵，串行发送队列消息（发送阻塞只影响本客户端）。"""
        try:
            while True:
                message = await queue.get()
                if message is None:
                    return
                await websocket.send_text(message)
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - Client exceptions are handled by _unregister_ws
            pass
        finally:
            self._unregister_ws(websocket)

    async def broadcast_update(self, data: Dict) -> None:
        """向所有 WebSocket 客户端推送更新（P1-14：非阻塞 + 有界队列背压）。

        只做一次序列化，然后 `put_nowait` 到每个客户端的有界队列；慢客户端
        队列满时**丢弃该条事件**（计数到 `_dropped_events`）并断开其登记，
        绝不把发送延迟传导到扫描主链路。

        Args:
            data: 要推送的数据字典。
        """
        if not self._ws_clients:
            return

        message = json.dumps(data, default=str, ensure_ascii=False)
        overflowed = set()

        for client in list(self._ws_clients):
            queue = self._ws_queues.get(client)
            if queue is None:
                continue
            try:
                queue.put_nowait(message)
            except asyncio.QueueFull:
                self._dropped_events += 1
                overflowed.add(client)

        if overflowed:
            logger.warning(
                f"⚠️ [Dashboard] {len(overflowed)} 个 WebSocket 客户端队列溢出，"
                f"已丢弃事件（累计 {self._dropped_events} 条）")
            for client in overflowed:
                self._unregister_ws(client)

    async def broadcast_event(self, event_type: str, payload: Dict) -> None:
        """PGEN-EVENT: 结构化事件广播（对齐 PentAGI 事件模型）。

        封装 broadcast_update，统一带 event_type/timestamp，供扫描链路（ReAct 思考、
        工具调用、记忆读写、情报查询等）按 ScanEvent 类型推送，TUI/Web/Tauri 共用。
        """
        await self.broadcast_update({
            "type": str(event_type),
            "timestamp": time.time(),
            "data": payload,
        })

    async def _broadcast_loop(self) -> None:
        """定时推送扫描进度（每 500ms）。"""
        while True:
            try:
                status = await self._get_cluster_status()
                await self.broadcast_update({
                    "type": "status",
                    "timestamp": time.time(),
                    "data": status,
                })
            except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt the main process
                logger.warning(f"⚠️ [Dashboard] 推送异常: {exc}")

            await asyncio.sleep(0.5)


    async def _connect_redis(self):
        """连接 Redis。

        Uses explicit 1s socket+connect timeouts plus connection backoff so
        a missing local Redis never starves the event loop. Without this, the
        /health and /metrics endpoints (and every broadcast tick) kept
        re-triggering a 1s blocking-connect attempt, producing cascading
        read-timeouts on the HTTP side.
        """
        if self._redis is not None:
            return self._redis
        now = time.monotonic()
        if now < self._redis_backoff_until:
            return None
        try:
            import redis.asyncio as aioredis
            socket_timeout = 1.0  # fast-fail: Redis optional
            self._redis = aioredis.from_url(
                self._redis_url,
                decode_responses=True,
                socket_timeout=socket_timeout,
                socket_connect_timeout=socket_timeout,
                retry_on_timeout=False,
                socket_keepalive=False,
                health_check_interval=0,
                single_connection_client=True,
            )
            await asyncio.wait_for(self._redis.ping(), timeout=socket_timeout)
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt the main process
            self._redis = None
            self._redis_backoff_until = now + self._redis_backoff_seconds
            return None
        # Success: clear backoff so a later transient blip is retried promptly.
        self._redis_backoff_until = 0.0
        return self._redis

    async def _get_cluster_status(self) -> Dict:
        """获取集群状态。"""
        await self._connect_redis()
        if self._redis is None:
            return {"status": "redis_unavailable"}

        try:
            workers = await self._redis.smembers(f"{self._prefix}:workers")
            task_queue_len = await self._redis.llen(f"{self._prefix}:tasks")
            result_queue_len = await self._redis.llen(f"{self._prefix}:results")

            return {
                "workers": len(workers),
                "worker_ids": list(workers),
                "pending_tasks": task_queue_len,
                "completed_tasks": result_queue_len,
                "timestamp": time.time(),
            }
        except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt the main process
            return {"error": str(exc)}

    @staticmethod
    def _reports_dir() -> Path:
        """报告目录。"""
        return Path(PROJECT_CACHE_DIR) / "reports"

    @staticmethod
    def _coverage_outlook(reports_dir: Path) -> Dict:
        """读同目录 coverage.json，产出扫描完整性的四态判定（只读，绝不建账本）。

        为什么存在（task-22，2026-10-13）：status 曾硬编码 "completed" —— 在
        0 findings 时等于向用户断言「目标扫完且没问题」，而实际可能是
        0 个引擎跑成功（与 2026-10-03 P0-2 同型缺陷，见
        core/mcp_server.py:1417-1419）。四态 unknown/error/partial/success + hint
        让「没跑完/没跑成」无法被读成「干净」。

        判定（只读 core/coverage.py 落盘的 snapshot，绝不经
        get_coverage_ledger() 触碰惰性创建 —— 查询路径不得篡改证据）：
          - coverage.json 缺失/解析失败/缺 complete 字段 → unknown；
          - complete=False 或 gaps 里存在 failed_or_blocked → partial；
          - 全绿 → success。error 态留给上游单点异常兜底路径（本函数自身
            全兜住，不让 dashboard 因账本不可读而崩）。

        已知归属缺陷（如实记录，修它需账本按 scan_id 归档，超出本卡）：
        coverage.json 与报告 JSON **同目录共享一份**
        （scan_runner.py:2963-2964 `json_path.parent / "coverage.json"`），
        下一次扫描会覆写 ⇒ 它只对「最近一次扫描」精确，历史 scan_id
        读到的是最新账本。SARIF 侧无此问题（report_generator.py:2063
        invocations 内嵌了按次判定的 executionSuccessful）。
        """
        out: Dict = {"status": "unknown", "coverage_complete": None,
                     "gaps": [], "hint": ""}
        cov_path = reports_dir / "coverage.json"
        try:
            with open(cov_path, "r", encoding="utf-8") as f:
                cov = json.load(f)
        except FileNotFoundError:
            out["hint"] = ("覆盖账本不可读（coverage.json 不存在）：无法判断本次"
                           "实际执行了哪些引擎，不能当作干净结论")
            return out
        except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt the main process
            out["hint"] = (f"覆盖账本不可读（coverage.json 解析失败：{exc}）："
                           "不能当作干净结论")
            return out
        if not isinstance(cov, dict) or "complete" not in cov:
            out["hint"] = ("覆盖账本缺 complete 字段（旧版本产物）：无法判定"
                           "扫描完整性")
            return out
        gaps = cov.get("gaps") or []
        out["coverage_complete"] = bool(cov.get("complete"))
        out["gaps"] = gaps if isinstance(gaps, list) else []
        failed_or_blocked = [g for g in out["gaps"]
                             if isinstance(g, dict)
                             and g.get("issue") == "failed_or_blocked"]
        if not out["coverage_complete"] or failed_or_blocked:
            out["status"] = "partial"
            if not out["coverage_complete"]:
                why = "扫描被标记为未完整结束"
            else:
                why = ("存在失败/被策略阻断的引擎："
                       + "、".join(str(g.get("engine"))
                                   for g in failed_or_blocked[:10]))
            out["hint"] = (f"覆盖账本存在缺口（{why}）—— findings 为空"
                           "**不代表目标安全**")
            return out
        out["status"] = "success"
        out["hint"] = "覆盖账本完整：全部应跑引擎均成功执行"
        return out

    def _load_report(self, scan_id: str) -> Optional[Dict]:
        """按 scan_id 加载报告 JSON。兼容带/不带 .json 后缀及 report_ 前缀。

        2026-10-03 安全修复（路径穿越）：原先 `reports_dir / scan_id` 直接拼接
        未经校验的 `scan_id`（来自 HTTP 端点，且**默认配置**就是回环绑定 + 无
        `DASHBOARD_TOKEN`）⇒ 实测 `scan_id="../../../../etc/passwd"` 可读任意文件，
        且三个候选里`f"report_{scan_id}.json"` 同样逃逸。
        现统一走共享校验（与 `mcp_server.finding.review` / `repo_manager` 同一函数）。
        """
        if not scan_id:
            return None
        from vulnclaw.core.utils import validate_safe_filename_fragment
        try:
            validate_safe_filename_fragment(scan_id, field="scan_id")
        except ValueError as exc:
            logger.warning(f"⚠️ [Dashboard] 拒绝非法 scan_id: {exc}")
            return None
        reports_dir = self._reports_dir()
        candidates = [
            reports_dir / scan_id,
            reports_dir / f"{scan_id}.json",
            reports_dir / f"report_{scan_id}.json",
        ]
        path = next((c for c in candidates if c.is_file()), None)
        if path is not None:
            try:
                with open(path, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
                logger.warning(f"⚠️ [Dashboard] 报告解析失败 {path.name}: {exc}")
                return None
        # When clicking any historical scan on the panel, it will report "not found". Here, match entries by scan_id substring precisely.
        # If still unable to retrieve, return None (**Does not change the original failure semantics**, just expands the search scope).
        from vulnclaw.core.utils import (list_archived_report_names,
                                         read_archived_report_text)
        for name in sorted(list_archived_report_names(reports_dir), reverse=True):
            if scan_id not in Path(name).name:
                continue
            text = read_archived_report_text(reports_dir, name)
            if not text:
                continue
            try:
                return json.loads(text)
            except Exception as exc:  # noqa: BLE001
                logger.warning(f"⚠️ [Dashboard] 归档报告解析失败 {Path(name).name}: {exc}")
                return None
        return None

    def _save_report(self, report: Dict, target: str, scan_id: str) -> Optional[Path]:
        """把扫描结果落盘为报告 JSON（供 /api/scans 等接口读取）。"""
        from vulnclaw.core.utils import validate_safe_filename_fragment
        validate_safe_filename_fragment(scan_id, field="scan_id")
        try:
            reports_dir = self._reports_dir()
            reports_dir.mkdir(parents=True, exist_ok=True)
            path = reports_dir / f"{scan_id}.json"
            with open(path, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2, ensure_ascii=False, default=str)
            return path
        except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
            logger.warning(f"⚠️ [Dashboard] 报告保存失败: {exc}")
            return None

    @staticmethod
    def _webhook_ref(ts: float, findings: List[Dict]) -> str:
        """确定性 webhook 引用：``<秒级时间戳>-<findings 内容哈希前 12 hex>``。"""
        digest = hashlib.sha1(
            json.dumps(findings, ensure_ascii=False, default=str, sort_keys=True).encode("utf-8")
        ).hexdigest()
        return "{}-{}".format(int(ts), digest[:12])

    def _append_webhook_feed(self, event: Dict) -> None:
        """把 ingest 事件追加到 ``_runtime_cache/webhook/feed.jsonl``（写失败静默降级）。"""
        try:
            webhook_dir = Path(PROJECT_CACHE_DIR) / "webhook"
            webhook_dir.mkdir(parents=True, exist_ok=True)
            with open(webhook_dir / "feed.jsonl", "a", encoding="utf-8") as f:
                f.write(json.dumps(event, ensure_ascii=False, default=str) + "\n")
        except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
            logger.warning(f"⚠️ [Dashboard] webhook feed 写入失败: {exc}")

    async def _get_scans(self) -> List[Dict]:
        """获取扫描列表（按报告文件修改时间倒序；**含归档里的历史报告**）。"""
        scans = []
        reports_dir = self._reports_dir()
        if not reports_dir.is_dir():
            return scans

        files = list(reports_dir.glob("report_*.json"))
        files += list(reports_dir.glob("web_*.json"))
        files.sort(key=lambda p: p.stat().st_mtime, reverse=True)

        outlook = self._coverage_outlook(reports_dir)
        live_names = set()
        for path in files[:100]:
            report = self._load_report(path.stem)
            if report is None:
                continue
            live_names.add(path.name)
            findings = report.get("vulnerabilities", [])
            scans.append({
                "scan_id": path.stem,
                "target": report.get("target", ""),
                "scan_time": report.get("scan_time", ""),
                **outlook,
                "elapsed_seconds": report.get("elapsed_seconds"),
                "total_tasks": report.get("total_tasks"),
                "processed_tasks": report.get("processed_tasks"),
                "findings_count": len(findings),
                "verified_findings": report.get("verified_findings", 0),
                "severity_stats": report.get("severity_stats", {}),
                "report_file": path.name,
            })

        # 2026-10-05: Historical reports in the archive should also be listed (marked `archived=True`).
        from vulnclaw.core.utils import (list_archived_report_names,
                                         read_archived_report_text)
        added = 0
        for name in sorted(list_archived_report_names(reports_dir), reverse=True):
            base = Path(name).name
            if base in live_names or added >= 100:
                continue
            text = read_archived_report_text(reports_dir, name)
            if not text:
                continue
            try:
                report = json.loads(text)
            except Exception as exc:  # noqa: BLE001
                logger.warning(f"⚠️ [Dashboard] 归档报告解析失败 {base}: {exc}")
                continue
            findings = report.get("vulnerabilities", [])
            scans.append({
                "scan_id": base[:-5] if base.endswith(".json") else base,
                "target": report.get("target", ""),
                "scan_time": report.get("scan_time", ""),
                **outlook,
                "elapsed_seconds": report.get("elapsed_seconds"),
                "total_tasks": report.get("total_tasks"),
                "processed_tasks": report.get("processed_tasks"),
                "findings_count": len(findings),
                "verified_findings": report.get("verified_findings", 0),
                "severity_stats": report.get("severity_stats", {}),
                "report_file": base,
                "archived": True,
            })
            added += 1
        return scans

    async def _get_scan_detail(self, scan_id: str) -> Dict:
        """获取扫描详情。"""
        report = self._load_report(scan_id)
        if report is None:
            return {"scan_id": scan_id, "status": "not_found",
                    "error": "报告不存在，扫描可能尚未完成"}
        # task-22: The detail endpoint also uses the four-state judgment (no longer hardcoded completed).
        outlook = self._coverage_outlook(self._reports_dir())
        return {
            "scan_id": scan_id,
            "target": report.get("target", ""),
            **outlook,
            "scan_time": report.get("scan_time", ""),
            "elapsed_seconds": report.get("elapsed_seconds"),
            "total_tasks": report.get("total_tasks"),
            "processed_tasks": report.get("processed_tasks"),
            "verified_findings": report.get("verified_findings", 0),
            "findings_count": len(report.get("vulnerabilities", [])),
            "severity_stats": report.get("severity_stats", {}),
            "tech_stack": report.get("tech_stack", []),
            "summary": report.get("summary", {}),
            "has_dag": "dag_profile" in report,
        }

    async def _get_findings(self, scan_id: str = None) -> List[Dict]:
        """获取漏洞列表。

        指定 scan_id 时返回该扫描的全部漏洞；
        未指定时聚合最近报告中的漏洞（每个条目补充 scan_id / id）。
        """
        if scan_id:
            report = self._load_report(scan_id)
            if report is None:
                return []
            findings = report.get("vulnerabilities", [])
            for i, finding in enumerate(findings):
                finding.setdefault("id", f"{scan_id}:{i}")
                finding.setdefault("scan_id", scan_id)
            return findings

        findings = []
        for scan in (await self._get_scans())[:20]:
            report = self._load_report(scan["scan_id"])
            if report is None:
                continue
            for i, finding in enumerate(report.get("vulnerabilities", [])):
                item = dict(finding)
                item.setdefault("id", f"{scan['scan_id']}:{i}")
                item.setdefault("scan_id", scan["scan_id"])
                findings.append(item)
        return findings

    async def _get_dag_status(self, scan_id: str) -> Dict:
        """获取 DAG 节点状态（优先读报告内 dag_profile，Redis 为扩展点）。"""
        report = self._load_report(scan_id)
        if report is None or "dag_profile" not in report:
            return {"scan_id": scan_id, "available": False, "nodes": []}

        dag = report["dag_profile"]
        nodes = []
        for node_id, info in (dag.get("nodes") or {}).items():
            nodes.append({
                "id": node_id,
                "type": info.get("type", node_id),
                "status": info.get("status", "unknown"),
                "retries": info.get("retries", 0),
                "duration_ms": info.get("duration_ms", 0),
            })
        return {
            "scan_id": scan_id,
            "available": True,
            "total_nodes": dag.get("total_nodes", len(nodes)),
            "status_counts": dag.get("status_counts", {}),
            "elapsed_seconds": dag.get("elapsed_seconds"),
            "nodes": nodes,
            "slowest_3_nodes": dag.get("slowest_3_nodes", []),
        }

    async def _start_scan(self, payload: Dict) -> Dict:
        """发起新的扫描任务（后台执行，完成后自动落盘报告）。"""
        target = (payload.get("target") or "").strip()
        if not target:
            return {"success": False, "error": "target 参数不能为空"}
        if not target.startswith(("http://", "https://")):
            target = "https://" + target
        max_tasks = payload.get("max_tasks")
        initial_qps = payload.get("initial_qps")
        scan_id = f"web_{int(time.time())}"

        async def _run():
            from vulnclaw.ai.orchestration import run_v100_scan
            from vulnclaw.core.utils import get_shared_session, close_shared_session
            session = await get_shared_session(target=target)
            try:
                report = await run_v100_scan(
                    target=target,
                    session=session,
                    max_tasks=max_tasks,
                    initial_qps=initial_qps,
                )
            except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
                logger.error(f"❌ [Dashboard] 扫描失败 {scan_id} ({target}): {exc}")
                return
            finally:
                await close_shared_session()
            if isinstance(report, dict):
                saved = self._save_report(report, target, scan_id)
                logger.info(f"📄 [Dashboard] 扫描完成: {scan_id} → {saved or '报告保存失败'}")

        # 2026-10-04: Strong reference must be held —— exception must be retrieved by someone, scan must be cancelable (see __init__ comments)
        _scan_task = asyncio.create_task(_run())
        self._scan_tasks.add(_scan_task)
        _scan_task.add_done_callback(self._scan_tasks.discard)
        logger.info(f"📊 [Dashboard] 已提交扫描任务: {scan_id} → {target}")
        return {
            "success": True,
            "scan_id": scan_id,
            "target": target,
            "status": "running",
            "message": "扫描已后台启动，完成后的报告将出现在扫描列表中",
        }

    async def _get_workers(self) -> List[Dict]:
        """获取 Worker 状态列表。"""
        await self._connect_redis()
        if self._redis is None:
            return []

        try:
            worker_ids = await self._redis.smembers(f"{self._prefix}:workers")
            workers = []
            for wid in worker_ids:
                info = await self._redis.hgetall(f"{self._prefix}:worker:{wid}")
                workers.append({
                    "id": wid,
                    "status": info.get("status", "unknown"),
                    "last_heartbeat": info.get("last_heartbeat", ""),
                    "tasks_completed": info.get("tasks_completed", "0"),
                })
            return workers
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
            return []

    async def start(self) -> None:
        """启动 Dashboard 服务器。"""
        import uvicorn

        app = self.create_app()

        self._broadcast_task = asyncio.create_task(self._broadcast_loop())

        logger.info(f"📊 [Dashboard] 启动: http://{self.host}:{self.port}")

        config = uvicorn.Config(
            app,
            host=self.host,
            port=self.port,
            log_level="info",
        )
        server = uvicorn.Server(config)
        await server.serve()

    async def stop(self) -> None:
        """停止 Dashboard。"""
        if self._broadcast_task:
            self._broadcast_task.cancel()
        if self._redis:
            await self._redis.close()
        logger.info("🛑 [Dashboard] 已停止")


def run_dashboard(host: str = "127.0.0.1", port: int = 8080):
    """CLI 入口：启动 Dashboard（fail-closed 校验失败时友好退出）。"""
    try:
        server = DashboardServer(host=host, port=port)
    except RuntimeError as exc:
        print(str(exc))
        raise SystemExit(2)
    asyncio.run(server.start())


if __name__ == "__main__":
    import argparse

    _parser = argparse.ArgumentParser(description="VULNCLAW Dashboard server")
    _parser.add_argument("--host", default="127.0.0.1", help="Bind host (default 127.0.0.1)")
    _parser.add_argument("--port", type=int, default=8080, help="Bind port (default 8080)")
    _args = _parser.parse_args()
    run_dashboard(host=_args.host, port=_args.port)

