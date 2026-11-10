# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""v100 orchestrator facade and public scan entry point."""
import asyncio
import contextlib
import gc
import time
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse
from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.context import get_scan_context
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import (
    async_get, vuln_category, restore_original_url, attach_post_exploit_playbook,
)
from vulnclaw.core.scanner import _load_engines
from vulnclaw.core.oob_channel import reset_oob_breaker
from vulnclaw.core.plugin_market import dispatch_plugin_event, dispatch_plugin_event_sync
from vulnclaw.core.auth.session_manager import get_session_manager
# 2026-10-24 阶段1建账本：落地/报告边界打点（ledger_emit 永不 raise，零控制流影响）
from vulnclaw.core.task_ledger import ledger_emit
from vulnclaw.ai.core import get_llm_client, get_memory
from .rate_limiter import get_rate_limiter
from .batch_processor import BatchProcessor
from .local_filter import get_local_filter
from .smart_queue import SmartTaskQueue
from .provider_balancer import get_balancer
from vulnclaw.engines.input_engines import BusinessLogicEngine


def compress_prompt(prompt: str, max_len: int = 16000) -> str:
    """P1-2: 超长 Prompt 压缩——超过 4k Token(~16000 字符)时仅保留
    (url, param, engine) 三元组关键行与判定指令，大幅降低 Token 消耗。"""
    if len(prompt) <= max_len:
        return prompt
    keys = ("url", "param", "engine", "URL", "参数", "目标", "index", "type")
    kept = [
        ln.strip()
        for ln in prompt.splitlines()
        if ln.strip() and any(k in ln for k in keys)
    ]
    header = "以下为压缩后的(URL,参数,引擎)三元组清单，请逐项判断是否存在漏洞：\n"
    body = "\n".join(kept)
    if len(body) > max_len:
        body = body[:max_len]
    logger.info(
        "♻️ [LLMCache] Prompt 压缩: %s → %s 字符（保留 %s 行三元组）",
        len(prompt), len(header + body), len(kept),
    )
    return header + body

def _norm_evidence(ev: str) -> str:
    """去重用：抹掉证据里的动态片段（随机 token / 端口 / 时间戳 / OOB 回调域名），
    使同源同型但带随机值（如 SSRF OOB 回调 ID）的发现能正确合并，避免报告噪声。"""
    import re
    s = str(ev or "").lower()
    s = re.sub(r"[0-9a-f]{12,}", "<hex>", s)
    s = re.sub(r"\d{9,13}", "<ts>", s)
    s = re.sub(r":\d{2,5}", ":<port>", s)
    s = re.sub(r"[a-z0-9]{10,}\.(oast|oob|burpcollaborator|interactsh)", "<oob>", s)
    return s.strip()


def _negative_endpoint_hit(url: str, neg_entries: list) -> bool:
    """判断 finding 的 url 是否**真正命中**负样本端点清单（2026-10-20 修缺陷 1）。

    为什么不用子串匹配：旧实现是 ``any(n in _url for n in _neg)`` —— **子串**判定，
    负样本 ``/safe`` 会把 ``/safety``、``/safe-mode``、``/unsafe``，以及参数值里含
    ``/safe``（如 ``/api?next=/safe``）的**真漏洞**一并吞掉：误伤面远大于收益，
    且被吞的恰恰是"看起来像 safe"的路径 —— 正是审计人员最该看的那些。

    口径（与 scripts/local_lab.py 的 GT 对齐：``/safe``、``/safe-escaped?q=``、``/safe-param?id=1``）：
      · path **完全相等**（去末尾 ``/`` 归一），绝不做子串；
      · 条目不含 ``?`` ⇒ 只比 path；
      · 条目含 ``?``（如 ``/safe-escaped?q=``）⇒ path 相等 **且** 条目 query 里的
        每个 ``k=v`` 都在被测 url 的 query 里；``v`` 为空串表示"该参数存在即可，值任意"。
    解析异常返回 False —— 解析失败绝不能变成"把 finding 丢掉"的理由（宁可留噪声，不可吞真漏洞）。
    """
    try:
        from urllib.parse import parse_qsl, urlsplit

        def _norm_path(u: str) -> str:
            _p = urlsplit(u).path or "/"
            if len(_p) > 1:
                _p = _p.rstrip("/") or "/"
            return _p

        _path = _norm_path(url)
        _qs = {}
        for _k, _v in parse_qsl(urlsplit(url).query, keep_blank_values=True):
            _qs.setdefault(_k, set()).add(_v)

        for _e in (neg_entries or []):
            _entry = str(_e or "").strip()
            if not _entry:
                continue
            if "?" in _entry:
                _ep, _eq = _entry.split("?", 1)
                if _norm_path(_ep) != _path:
                    continue
                _hit = True
                for _k, _v in parse_qsl(_eq, keep_blank_values=True):
                    if _k not in _qs:
                        _hit = False
                        break
                    if _v and _v not in _qs[_k]:
                        _hit = False
                        break
                if _hit:
                    return True
            elif _norm_path(_entry) == _path:
                return True
        return False
    except Exception:  # noqa: BLE001 - 解析失败不得导致 finding 被丢
        return False


def finding_dedup_key(finding: Dict) -> Tuple[str, str, str, str]:
    """去重键 **(url, parameter, type, method)** —— 全项目**唯一真源**。

    2026-10-08 修缺陷 B（High）时新增。此前同一套去重存在**两套口径**：
      · 正规去重（`_add_finding`）：四元组，且「证据归一后相同才合并」
      · 8 处前置预过滤（`phases_executor`）：二元组 (url, type)，**无证据判定**
    ⇒ 预过滤比正规策略更粗 ⇒ 同一 url 上「不同 parameter、证据不同」的同类漏洞
      在预过滤就被整条丢弃，永远到不了证据合并 / `_enrich_finding`。

    ⚠️ 所有填充点（`_seen_ut.add`）与所有消费点（预过滤 `in self._seen_ut`）
       **必须**都走这个函数 —— 任何一处另写键字面量都会让缺陷 B 复活。
       `tests/test_defect_b_dedup_key_guard.py` 用 AST 强制这一点。
    """
    return (
        str(finding.get("url", "") or ""),
        str(finding.get("parameter", "") or ""),
        str(finding.get("type", "") or ""),
        str(finding.get("method", "unknown") or "unknown"),
    )


from vulnclaw.engines.auxiliary_engines import APIVersionDiffEngine, RequestSmugglingEngine, HTTP2WebSocketEngine  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
from vulnclaw.engines.http_engines import CachePoisonEngine  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
from .phases import bind_phase_methods  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
from vulnclaw.core_modules.metrics import get_metrics  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
from vulnclaw.modules.live_intake import LiveIntake, drain_pending, set_live_intake  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
from vulnclaw.ai.v100.orchestrator_findings import FindingEvidenceMixin  # noqa: E402 - PoC 富化方法统一收口到 mixin（2026-09-24）
def build_multi_role_sessions(session_mgr, role_tokens: Dict[str, Dict], domain: str = "127.0.0.1") -> int:
    """多角色会话装载函数（供 IDOR/BOLA 多账号 E2E 与脚本直接调用）。

    背景：`_init_multi_role` 只为单个 "default" 角色建会话，导致 IDOREngine
    `scan_with_roles` 拿不到 ≥2 个角色而一直"IDOR 检测将跳过"。本函数为
    role_tokens 中的每个角色建立独立会话（各自 Authorization / Cookie）并注入
    session_manager，让多角色扫描链路可被真实调用。

    刻意**不修改** `_init_multi_role` 的行为——单会话默认语义保持不变，
    多角色装载由调用方显式触发（本文件内最小改动，不动架构）。

    参数
    ----
    session_mgr: SessionManager 实例（session_manager.get_session_manager()）
    role_tokens : {role: {"authorization" 或 "token": str, ["cookie"|"cookies"]: Dict}}
    domain      : Cookie 域名键（本地 mock 用 127.0.0.1）
    返回已注入角色数。
    """
    count = 0
    for role, creds in (role_tokens or {}).items():
        if not isinstance(creds, dict):
            continue
        token_dict: Dict[str, str] = {}
        extra_headers: Dict[str, str] = {}
        _auth = creds.get("authorization") or creds.get("token") or creds.get("Authorization")
        if _auth:
            _bearer = _auth if str(_auth).startswith(("Bearer ", "Basic ")) else f"Bearer {_auth}"
            token_dict["Authorization"] = _bearer
            # add_session 在构造 aiohttp.ClientSession 之后才把 token 写进 headers，
            # 而 aiohttp 构造时已快照该 dict → token 发不出去（真实多角色会 401）。
            # 用 extra_headers（构造前合并）确保 Authorization 进入会话默认头。
            extra_headers["Authorization"] = _bearer
        cookie_dict = creds.get("cookie") or creds.get("cookies")
        session_mgr.add_session(
            role=role,
            cookie_dict=cookie_dict if isinstance(cookie_dict, dict) and cookie_dict else None,
            token_dict=token_dict or None,
            extra_headers=extra_headers or None,
            domain=domain or "127.0.0.1",
        )
        count += 1
    return count


# 2026-10-17: funnel ledger path override. Production keeps the historical
# relative path; tests point it at a temp dir so pytest runs stop polluting
# the real metrics ledger (measured: 1766 of 1778 lines were pytest artifacts,
# which made every did-my-change-help question unanswerable).
FUNNEL_LEDGER_PATH = ""

class V100Orchestrator(FindingEvidenceMixin):
    """v100 facade coordinating the scan phases."""
    _safe_params = {
        'callback', '_', 'timestamp', 'nonce', 'version', 'format',
        'cors', 't', 'v', 'ver', 'ts', 'time', 'rand', 'random',
        'session', 'token', 'csrf', 'authenticity_token', 'utf8'
    }

    def __init__(self, target: str, session, max_tasks: int = None, initial_qps: int = None, resume: bool = False,
                 profile: str = "", adaptive: bool = False):
        self.target = target
        self.session = session
        self._user_max_tasks = max_tasks
        self._user_initial_qps = initial_qps
        self.scan_adaptive = bool(adaptive)
        self.max_tasks = max_tasks if max_tasks is not None else 200
        self.context = get_scan_context()
        self.shared_knowledge = self._ensure_shared_knowledge()
        self._normal_responses_lock = asyncio.Lock()
        # 2026-10-20：真实值是 `(status, text, headers)` 三元组（2026-09-19 契约归一），
        # 原注解 Dict[str, Dict] 从没对上过，误导所有读代码的人。
        self._normal_responses: Dict[str, Tuple[int, str, Any]] = {}
        # 2026-09-21：基线时间戳（供 TTL 老化 + 坏基线自愈）。见 NORMAL_BASELINE_TTL_S。
        self._normal_responses_ts: Dict[str, float] = {}
        # 2026-10-20（D2）：坏基线**负缓存**，只存时间戳不存响应体。见 NORMAL_BASELINE_UNUSABLE_TTL_S。
        self._normal_responses_unusable: Dict[str, float] = {}
        self._max_normal_responses = 500
        # 优化5: 基线响应 single-flight（同一 URL 的并发任务只发一次 baseline GET）
        self._normal_resp_inflight: Dict[str, Any] = {}
        self.memory = None
        self.rate_limiter = None
        self.batch_processor = None
        self.local_filter = None
        self.task_queue = None
        self._collaborator_domain = None
        self.balancer = get_balancer()
        self._model_to_provider = {}
        self.engines, self.engine_map = _load_engines()
        # 初始化SPA检测器并传递给所有引擎（detect 延迟到 run() 异步上下文执行，
        # 修复：__init__ 是同步方法，await 导致 SyntaxError 使整个包无法导入）
        from vulnclaw.core.detectors.spa_detector import SpaFingerprintDetector
        spa_detector = SpaFingerprintDetector(self.session)

        for engine in self.engines:
            engine.spa_detector = spa_detector
        self._spa_detector = spa_detector

        self._ensure_engines()
        # 工作流10：扫描预算模式（空=不启用，保持全量默认行为）
        self.scan_profile_name = str(profile or "")
        self.scan_profile_applied = False
        # recon 阶段预算上界（秒）。None = 不设上界（**生产默认**，地板由
        # RECON_BUDGET_FLOOR_S 与 DEEP_RECON_TIMEOUT_S+300 决定）。
        # 仅当用户**显式选定档位**且该档位带墙钟时才被 _apply_scan_profile 收紧。
        self._recon_budget_ceiling_s = None
        self.scan_payload_depth = 0
        self.scan_payload_depth_map = {}
        self.scan_concurrency = 0
        self.scan_budget_requests = 0
        if self.scan_profile_name:
            self.scan_profile_applied = self._apply_scan_profile()
        logger.info(f"✅ 加载 {len(self.engines)} 个漏洞检测引擎（已配置SPA检测器）")
        self._model_pool = self._get_model_pool()
        self._ai_enabled = bool(self._model_pool)
        self._model_index = 0
        # C3 降档幂等标志（2026-10-16）：成本熔断降档只允许发生一次，防反复改池。
        self._cost_degrade_applied = False
        self._model_lock = asyncio.Lock()
        self._model_stats = {m: 0 for m in self._model_pool}
        self._model_failures = {m: 0 for m in self._model_pool}
        self._timeout_streaks: Dict[str, int] = {}  # P2-1: 任务类型连续超时计数
        self.findings: List[Dict] = []
        self._pending_review: List[Dict] = []  # 终稿收敛：AI/技术均未实锤的存疑发现
        # 2026-10-24 R33 账本修：**入库时刻快照**（key=(url,type,param) → 落库时状态）。
        # 只被 _add_finding 的新增分支写入、只被 _funnel_summary 读取（报告前做差）。
        # 存在理由（R33 实测蒸发 +4 的根因之一）：verify 尾部的 C9/C10 是**整表替换**式
        # 过滤（phases_verify.py:3337-3338），被它摘掉的条目既不 emit dropped、也不进
        # pending_review ⇒ 账本上只剩 landed，"落地后去哪了"无法回答。有此快照才能在
        # 报告边界把「入库过但报告里没有」的条目逐条补成 dropped（见 _funnel_summary）。
        self._ledger_appended: Dict[tuple, Dict] = {}
        self._ledger_removed_emitted: Set[tuple] = set()
        self._finding_keys: Set[tuple] = set()
        # 修复"越扫越卡"：url+type 级 O(1) 去重索引，替代 executor 各全局扫描线
        # 对 self.findings 的全量 any(...) 遍历（findings 越多每次判定越慢 = O(n^2)）。
        self._seen_ut: Set[tuple] = set()
        self._pending_verify: List[Dict] = []
        self._max_pending_verify = 2000  # 限制最大待验证数
        # --- 流水线验证（stream-verify）状态 ------------------------------------------------
        # 流式 verify：动态预算（P3-1）或 3 秒超时 → 触发一次增量 verify。
        # _stream_budget_n 作为基础批大小，预算 = min(50, 5 + len(pending)//10) + 令牌自适应。
        self._stream_budget_n = 5
        self._stream_timeout_s = 2.0  # 性能优化：3.0→2.0，让 finding 更快进入流式验证
        self._pending_verify_lock = asyncio.Lock()
        self._stream_event = asyncio.Event()
        self._stream_task: Optional["asyncio.Task[None]"] = None
        self._stream_started = False
        self._stream_stopped = False
        # 已流过增量 verify 或被放入批量队列的条目指纹（去重 key）。
        # 去重 key 与 _verify_all_findings 中最终入 findings 的保持一致。
        # 有界重验计数（Fix-3b）：Fix-3a 让「AI 未表态/降级」的条目不写 touched 以便重验，
        # 但 LLM 长期不可用时降级恒真 ⇒ 同一批被反复捞出（2026-10-20 R12：5 个唯一 finding 验了 817 次、空转 36 分钟）。
        # 这里按去重 key 累计重验次数，达到 settings.stream_verify_max_recheck 即强制写回 touched 并打 WARNING。
        self._stream_recheck_counts: Dict[tuple, int] = {}
        self._stream_touched_keys: Set[tuple] = set()
        self._stream_processed_count = 0
        self._stream_batches = 0
        self._stream_errors = 0
        self._recon_brief: Dict = {}
        self._processed_params: set = set()
        # E4: 早停——参数已确认高危/严重漏洞则跳过剩余引擎（减少无效调用）
        self._confirmed_params: set = set()
        self._confirmed_categories: Dict = {}
        # E1: 增量扫描——记录已扫 (engine, target, param)，下次运行跳过
        self._incremental_scanned: set = set()
        try:
            import os as _os
            import json as _json
            if settings.incremental_scan:
                _ip = settings.incremental_state_file or ""
                if _ip and _os.path.exists(_ip):
                    with open(_ip, "r", encoding="utf-8") as _f:
                        _loaded = _json.load(_f)
                    for _k in _loaded:
                        if isinstance(_k, (list, tuple)) and len(_k) == 3:
                            self._incremental_scanned.add(tuple(_k))
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            audit_suppressed()
        # P5-1: SQLite 断点续扫存储（A4.6 落地）
        # 每个 target 一个确定性 DB：PROJECT_CACHE_DIR/persistence/<safe_target>.db
        self._resume = bool(resume)
        self._resume_stage_index = -1
        self._resume_skip_done = False   # 续扫时主循环跳过已扫 (engine,target,param)
        self._checkpoint = None
        try:
            from vulnclaw.core_modules.sqlite_persistence import (
                SqliteCheckpointStore,
                db_path_for_target,
            )
            self._checkpoint = SqliteCheckpointStore(db_path_for_target(self.target))
            if self._resume:
                _info = self._checkpoint.resume_info()
                if _info.get("should_resume"):
                    self._resume_stage_index = int(_info["stage_index"])
                    logger.info(
                        f"♻️ [P5-1 续扫] 检测到断点: 已完成阶段 #{self._resume_stage_index}，"
                        f"将从下一阶段恢复（kill -9 不重扫已完成阶段）"
                    )
                else:
                    logger.info(f"ℹ️ [P5-1 续扫] 无有效断点（{_info.get('reason','')}），按全新扫描进行")
            else:
                # 非续扫模式：清空可能存在的上一次残留检查点，保证全新起点
                self._checkpoint.reset()
                self._checkpoint.init_scan(scan_id="", target=self.target)
        except Exception as _e:  # noqa: BLE001
            logger.warning(f"⚠️ [P5-1] 检查点存储初始化失败（降级为无持久化）: {_e}")
            self._checkpoint = None
        # S1: engine_bundle 首次执行结果（param -> [result, ...]），供 ReAct 深挖判断模糊参数
        self._bundle_results: Dict[str, List[Dict]] = {}
        self._start_time = time.time()
        self._total_engine_calls = 0
        # G4 可观测性：每引擎统计（调用/命中/超时/错误/耗时）+ 每阶段耗时
        self._engine_metrics: Dict[str, Dict] = {}
        self._phase_timings: Dict[str, float] = {}
        # SP18 编排可观测性：协调阶段（chain_router/react_deep_dive/agent_coordinator）起止时间
        self._orchestration_stages: Dict[str, Tuple[float, float]] = {}
        self._coord_dispatch_count: int = 0  # SP18 协调器派发子 agent 数
        # SH17.1 阶段预算：per-phase wall-clock 上限（settings 带默认值；<=0 不限制）
        self._phase_timeouts_hit: List[str] = []
        # 2026-10-03：阶段**异常终止**台账（与 _phase_timeouts_hit 对称）。
        # 起因：DualAgent 的 gather(return_exceptions=True) 把异常对象整个丢弃，
        # ⇒ scan/agent_coordinator 崩了也照样产出"看起来完整"的报告。
        self._phase_errors_hit: List[Dict[str, str]] = []
        self._phase_budgets: Dict[str, int] = {}
        for _n in self._STAGES:
            _b = int(getattr(settings, f'phase_timeout_{_n}_s', 0) or 0)
            if _b > 0:
                self._phase_budgets[_n] = _b
        self._direct_findings = 0
        self._browser_passive_task = None  # 浏览器被动爬虫后台任务
        self._nuclei_findings = 0
        self._idor_findings = 0
        self._cred_findings = 0
        self._business_findings = 0
        self._api_version_findings = 0
        self._smuggling_findings = 0
        self._http2_ws_findings = 0
        self._cache_poison_findings = 0
        self._task_counter = 0
        self._concurrency_semaphore = asyncio.Semaphore(settings.scan_concurrency)
        self._stats_ttl = 1.0
        self._rate_stats_cache: Optional[Tuple[float, Dict]] = None
        self._model_stats_cache: Optional[Tuple[float, Dict]] = None
        self._stats_cache_lock = asyncio.Lock()
        self._enable_deep_recon = True
        self._enable_idor = True
        self._enable_default_creds = True
        self._enable_ffuf = True
        self._enable_business_logic = True
        self._enable_api_version = True
        self._enable_smuggling = True
        self._enable_http2_ws = True
        bind_phase_methods(self)
        self._init_multi_role()
        logger.info("=" * 70)
        logger.info("🧠 v100 终极版 (5模型自动负载均衡 + 智能调速)")
        logger.info(f"   目标: {target}")
        logger.info(f"   用户设定最大任务: {max_tasks or '自动'}")
        logger.info(f"   用户设定初始QPS: {initial_qps or '自动'}")
        logger.info(f"   引擎: {len(self.engines)} 个")
        logger.info(f"   AI模型池: {self._model_pool} ({len(self._model_pool)} 个，{'启用' if self._ai_enabled else '纯引擎模式'})")
        logger.info("   并发上限: 40 任务, 8 QPS（保护模式）")
        logger.info("=" * 70)

    def _ensure_shared_knowledge(self) -> Dict[str, Dict]:
        shared = getattr(self.context, "shared_knowledge", None)
        if not isinstance(shared, dict):
            shared = {"tool_stats": {}, "experiences": [], "targets": {}}
            self.context.__dict__["shared_knowledge"] = shared
        shared.setdefault("tool_stats", {})
        shared.setdefault("experiences", [])
        shared.setdefault("targets", {})
        self.context.__dict__["shared_knowledge"] = shared
        return shared

    def _share_knowledge(self, tool_name: str = "", success: bool = True, detail: str = "") -> Dict[str, Dict]:
        shared = self._ensure_shared_knowledge()
        tool_key = tool_name or "unknown"
        stats = shared["tool_stats"].setdefault(tool_key, {"success": 0, "failure": 0})
        if success:
            stats["success"] += 1
        else:
            stats["failure"] += 1
        shared["targets"][self.target] = time.time()
        if detail:
            shared.setdefault("experiences", []).append({
                "target": self.target,
                "tool": tool_key,
                "success": bool(success),
                "detail": detail[:200],
                "timestamp": time.time(),
            })
        logger.debug(f"🔁 [OrchestratorKnowledge] tool={tool_key} success={success} stats={stats}")
        return shared

    async def _auto_tune(self) -> tuple:
        if self._user_max_tasks is not None and self._user_initial_qps is not None:
            return self._user_initial_qps, self._user_max_tasks

        score = 0
        try:
            logger.info("   📊 正在探测目标抗压能力...")
            _t_probe_start = time.perf_counter()
            status, body, headers = await async_get(self.target, session=self.session, timeout=settings.request_timeout)
            # 延迟反馈（2026-09-19）：同一次探测请求顺带测真实 RT，不产生额外流量。
            rt_ms = (time.perf_counter() - _t_probe_start) * 1000.0

            # 见 docs/records/incidents/2026-09-16-header-name-case-sensitive.md —— 头名大小写敏感会让 CDN(+20/+15) 与 WAF 头(+5) 分支静默失效、score 恒低 ⇒ 档位永远落最保守档。统一转小写键查询（打分权重与档位阈值完全不变）。
            _h = {str(k).lower(): v for k, v in (headers or {}).items()}

            cf_ray = _h.get('cf-ray', '')
            server = _h.get('server', '')
            x_powered = _h.get('x-powered-by', '')

            if cf_ray or 'cloudflare' in server.lower():
                score += 20
                logger.info("      🔍 检测到 Cloudflare CDN (+20)")
            if 'akamai' in server.lower() or 'akamaitech' in server.lower():
                score += 20
                logger.info("      🔍 检测到 Akamai CDN (+20)")
            if 'fastly' in server.lower():
                score += 15
                logger.info("      🔍 检测到 Fastly CDN (+15)")
            if 'cloudfront' in server.lower() or 'aws' in server.lower():
                score += 15
                logger.info("      🔍 检测到 AWS CloudFront (+15)")

            if status == 200:
                score += 5
            if status in (403, 401):
                score += 3

            if 'java' in x_powered.lower() or 'jetty' in server.lower() or 'tomcat' in server.lower():
                score += 5
                logger.info("      🔍 检测到 Java 后端 (+5)")
            if 'go' in server.lower():
                score += 5
                logger.info("      🔍 检测到 Go 后端 (+5)")

            waf_headers = ['x-sucuri-id', 'x-akamai-transformed', 'x-iinfo', 'x-cdn', 'x-protected-by']
            for h in waf_headers:
                if h in _h:  # 走归一化后的头表（原 `h in headers` 对 HTTP/2 小写头名失效）
                    score += 5
                    logger.info(f"      🔍 检测到 WAF 头部: {h} (+5)")
                    break

            if score >= 50:
                qps = min(8, 5 + score // 15)
                tasks = min(40, 20 + score // 5)
                level = "🚀 超大型站（极速模式，已限保护上限）"
            elif score >= 35:
                qps = min(6, 4 + score // 12)
                tasks = min(30, 15 + score // 6)
                level = "📈 大型站（高速模式）"
            elif score >= 20:
                qps = 4
                tasks = 20
                level = "📊 中型站（平衡模式）"
            else:
                qps = 2
                tasks = 15
                level = "🐢 小型站（保守模式）"

            logger.info(f"   ⚡ 自适应调速: {level}")
            logger.info(f"      📊 抗压分数: {score} 分 → QPS: {qps}, 并发任务: {tasks}")

            # 延迟反馈降档（2026-09-19）：score 只反映"目标是什么"（CDN/WAF/后端），
            # 完全不反映"此刻有多慢"。弱网或目标已过载时 score 仍可能很高，
            # 只按 score 给高档位就是持续加压。这里用刚刚这次探测的真实 RT 兜底降档，
            # 不需要任何额外请求。阈值 0 = 关闭。
            _slow_ms = int(settings.auto_tune_slow_latency_ms or 0)
            if _slow_ms > 0 and rt_ms > _slow_ms:
                _qps_before, _tasks_before = qps, tasks
                qps = min(qps, 2)
                tasks = min(tasks, 15)
                logger.warning(
                    f"      🐌 延迟降档: latency={rt_ms:.0f}ms > 阈值 {_slow_ms}ms → "
                    f"降档 qps={qps}(原 {_qps_before}), tasks={tasks}(原 {_tasks_before})"
                )

            # 可选增强：容量探测（ENABLE_TARGET_PROBE）已跑过时，叠加其安全上限（取 min）。
            # 探针是 opt-in、结果来自模块级缓存（本次不发新请求）；任何异常一律忽略 ——
            # 探针问题绝不能中断调速（T15 容错纪律）。
            if settings.enable_target_probe:
                try:
                    from vulnclaw.core.target_capacity_probe import (
                        get_safe_concurrency,
                        get_safe_qps,
                    )

                    _probed_qps = get_safe_qps(self.target)
                    _probed_tasks = get_safe_concurrency(self.target)
                    # 口径：qps/tasks 全程保持 **int**（探针返回 float，向下取整更保守）；
                    # 下游 get_rate_limiter(initial_qps) 不该收到 float。
                    if _probed_qps is not None and int(_probed_qps) < int(qps):
                        qps = int(_probed_qps)
                        logger.info(f"      📉 容量探测上限生效: QPS → {qps}")
                    if _probed_tasks is not None and int(_probed_tasks) < int(tasks):
                        tasks = int(_probed_tasks)
                        logger.info(f"      📉 容量探测上限生效: 并发任务 → {tasks}")
                except Exception as _pe:  # noqa: BLE001 - T15: 探针异常不得影响调速
                    logger.debug(f"      ⚠️ 容量探测上限读取失败（忽略）: {_pe}")

            if self._user_initial_qps is not None:
                qps = self._user_initial_qps
            if self._user_max_tasks is not None:
                tasks = self._user_max_tasks

            return qps, tasks

        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"   ⚠️ 自适应调速探测失败: {e}，使用保守默认值")
            return 2, 15

    def _force_gc(self):
        gc.collect()
        logger.debug("   🧹 主动 GC 释放内存")

    async def _safe_execute_task(self, task: Dict) -> Optional[Dict]:
        result = None
        try:
            result = await self._execute_task(task)
        except asyncio.CancelledError:
            logger.debug(f"⏹️ 任务被取消，重新入队: {task}")
            if task and hasattr(self.task_queue, 'retry_task'):
                await self.task_queue.retry_task(task.get('task_id', ''))
            raise
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"   ❌ 任务异常: {e}")
        finally:
            # 修复：移除 task.clear()。原代码在任务超时/取消后被 clear，
            # 但队列重排队的是同一个 dict 引用 → 重试执行的是"空任务"，
            # 每次空跑满 120s 超时，烧完重试预算后被丢弃（有效工作全部丢失）。
            self._task_counter += 1
            if self._task_counter % 20 == 0:
                self._force_gc()
        return result

    async def _run_browser_passive(self):
        """后台被动爬虫：启动 Playwright 浏览器 → 爬取目标 → 流量回注 LiveIntake。

        浏览器被动爬虫：将页面请求/响应对注入引擎管线做被动分析。
        注意：不使用 settings.proxy（可能是未启动的外部代理地址），浏览器直连目标。
        """
        try:
            from vulnclaw.core.browser_ai_agent import BrowserAIAgent, passive_pairs_to_intake
        except ImportError:
            logger.debug("浏览器被动爬虫模块不可用，跳过")
            return
        agent = BrowserAIAgent(headless=True, proxy=None)
        try:
            pairs = await agent.passive_crawl(self.target, timeout=30)
            if pairs:
                fed = passive_pairs_to_intake(pairs, source="browser_passive")
                logger.info(f"🕵️ [被动爬虫] 收集 {len(pairs)} 条流量，回注 {fed} 个参数到引擎管线")
            else:
                logger.debug("🕵️ [被动爬虫] 未捕获到有效流量")
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"⚠️ 被动爬虫异常: {e}")
        finally:
            try:
                await agent.stop()
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                pass

    def _get_model_pool(self) -> List[str]:
        """读取 AI 模型池（0~N 个）。

        AI_MODELS 为空或未配置 → 返回空列表 = 纯引擎模式，
        不调用任何 AI，扫描照常执行（AI 增强自动降级跳过）。
        """
        try:
            from vulnclaw.ai.core import get_configured_ai_models
            pool = get_configured_ai_models()
            if not pool:
                logger.info("ℹ️ 未配置 AI 模型（AI_MODELS 为空），进入纯引擎模式")
            return pool
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"加载模型池失败: {e}，使用默认模型")
            return settings.DEFAULT_AI_MODEL_CODES

    def _models_for_task(self, task_type: str) -> List[str]:
        """P2-1: 任务类型 → 候选模型列表（router 推荐 ∩ 全局池）。

        verify→大模型(glm-4.7)、filter→小模型(glm-4-flash)，
        其余任务退回全局池轮询，保持既有行为。
        """
        try:
            from vulnclaw.ai.core import get_model_router
            router = get_model_router()
            preferred = router.get_models_for_task(task_type, max_models=3)
            candidates = [m for m in preferred if m in self._model_pool]
            if candidates:
                return candidates
        except Exception as e:  # noqa: BLE001
            logger.debug(f"任务模型路由失败，使用全局池: {e}")
        return list(self._model_pool)

    async def _get_next_model(self, task_type: str = "default") -> str:
        async with self._model_lock:
            if not self._model_pool:
                return ""

            candidates = self._models_for_task(task_type)
            for offset in range(len(candidates)):
                idx = (self._model_index + offset) % len(candidates)
                candidate = candidates[idx]
                if self._model_failures.get(candidate, 0) <= 3:
                    self._model_index = (idx + 1) % len(candidates)
                    self._model_stats[candidate] = self._model_stats.get(candidate, 0) + 1
                    return candidate

            # 任务候选全失败 → 退回全局池兜底
            for offset in range(len(self._model_pool)):
                idx = (self._model_index + offset) % len(self._model_pool)
                candidate = self._model_pool[idx]
                if self._model_failures.get(candidate, 0) <= 3:
                    self._model_index = (idx + 1) % len(self._model_pool)
                    self._model_stats[candidate] = self._model_stats.get(candidate, 0) + 1
                    return candidate

            for m in self._model_pool:
                self._model_failures[m] = 0
            self._model_stats[self._model_pool[0]] = self._model_stats.get(self._model_pool[0], 0) + 1
            return self._model_pool[0]

    async def _record_model_result(self, model: str, success: bool, error_msg: str = ""):
        async with self._model_lock:
            if success:
                self._model_failures[model] = max(0, self._model_failures.get(model, 0) - 1)
            else:
                self._model_failures[model] = self._model_failures.get(model, 0) + 1
                if self._model_failures[model] >= 5:
                    logger.warning(f"⚠️ 模型 {model} 连续失败 {self._model_failures[model]} 次，将暂时跳过")
        self._share_knowledge(f"model:{model}", success=success, detail=error_msg or "ok")

    async def _get_model_stats(self) -> Dict:
        # 2026-10-26：原「与 orchestrator_models.py 同源两份实现」已收口（mixin 文件已删，本文件是唯一实现）
        # （铁律 12：同一语义 ≥2 套实现 ⇒ 只修一处＝假闭环）。改这里必须同步改那边。
        async with self._model_lock:
            stats = {
                "total_calls": sum(self._model_stats.values()),
                "per_model": dict(self._model_stats),
                "failures": dict(self._model_failures),
            }
        # 2026-10-05：补真实 token 用量（原先只有调用次数 ⇒ 事后算不出花了多少）。
        try:
            from vulnclaw.ai.core import TokenBudget

            _totals = TokenBudget.totals_snapshot()
            stats["tokens_per_model"] = _totals
            stats["total_tokens"] = sum(v["total_tokens"] for v in _totals.values())
        except Exception:  # noqa: BLE001 - 统计缺失不得影响扫描
            stats["tokens_per_model"] = {}
            stats["total_tokens"] = 0
        return stats

    async def get_rate_stats_cached(self) -> Dict:
        now = time.time()
        if self._rate_stats_cache is not None:
            ts, cached = self._rate_stats_cache
            if now - ts < self._stats_ttl:
                return cached
        async with self._stats_cache_lock:
            now = time.time()
            if self._rate_stats_cache is not None:
                ts, cached = self._rate_stats_cache
                if now - ts < self._stats_ttl:
                    return cached
            fresh = await self.rate_limiter.get_stats()
            self._rate_stats_cache = (now, fresh)
            return fresh

    async def get_model_stats_cached(self) -> Dict:
        now = time.time()
        if self._model_stats_cache is not None:
            ts, cached = self._model_stats_cache
            if now - ts < self._stats_ttl:
                return cached
        async with self._stats_cache_lock:
            now = time.time()
            if self._model_stats_cache is not None:
                ts, cached = self._model_stats_cache
                if now - ts < self._stats_ttl:
                    return cached
            fresh = await self._get_model_stats()
            self._model_stats_cache = (now, fresh)
            return fresh

    async def _penalize_task_models(self, task_type: str):
        """P2-1: 连续 2 次超时 → 临时拉黑该任务主模型（failures=5 跳过），自动降级更小模型。"""
        try:
            from vulnclaw.ai.core import get_model_router
            router = get_model_router()
            primary = router.recommend_primary_model(task_type)
            async with self._model_lock:
                if primary and primary in self._model_failures:
                    self._model_failures[primary] = max(self._model_failures.get(primary, 0), 5)
                    logger.warning(f"⏱️ [P2-1] 任务 {task_type} 连续 2 次超时，临时降级主模型 {primary}")
        except Exception as e:  # noqa: BLE001
            logger.debug(f"超时模型降级失败: {e}")

    async def _ask_ai(
        self,
        prompt: str,
        system: str = "",
        temperature: float = 0.1,
        max_tokens: int = 2048,
        compress: bool = False,   # P1-2: 超长 Prompt 压缩为三元组
        use_cache: bool = False,  # P1-2: 语义缓存（1h TTL）
        task_type: str = "default",  # P2-1: verify→大模型 / filter→小模型
        usage_site: str = "",  # A4.4/SP8: 成本台账调用点标签
    ) -> str:
        """带总超时的 AI 调用入口。

        修复 attack 节点挂起：底层 client.ask 无外层超时（GLM-4.7 内层超时 3600s），
        429 退避 + 多模型 fallback 链最坏可阻塞数十分钟。这里包 90s 硬超时，
        超时直接抛错，由调用方的任务重试/引擎跳过逻辑兜底。
        """
        if not getattr(self, '_ai_enabled', True):
            raise RuntimeError("AI 未配置（纯引擎模式），跳过 AI 增强")
        if compress:
            prompt = compress_prompt(prompt)
        try:
            return await asyncio.wait_for(
                self._ask_ai_impl(prompt, system, temperature, max_tokens, use_cache=use_cache, task_type=task_type, usage_site=usage_site),
                timeout=float(settings.ai_router_timeout),
            )
        except asyncio.TimeoutError as exc:
            # P2-1: 连续 2 次超时 → 自动降级更小模型
            self._timeout_streaks[task_type] = self._timeout_streaks.get(task_type, 0) + 1
            if self._timeout_streaks[task_type] >= 2:
                self._timeout_streaks[task_type] = 0
                await self._penalize_task_models(task_type)
            raise RuntimeError(f"AI 调用总超时 (90s): {prompt[:60]}...") from exc

    async def _ask_ai_impl(
        self,
        prompt: str,
        system: str = "",
        temperature: float = 0.1,
        max_tokens: int = 2048,
        use_cache: bool = False,  # P1-2
        task_type: str = "default",  # P2-1
        usage_site: str = "",  # A4.4/SP8: 成本台账调用点标签
    ) -> str:
        model = await self._get_next_model(task_type)
        fallback_model_name = model

        try:
            client = get_llm_client(force_new=False, models=[model])
            result = await client.ask(
                prompt,
                system=system,
                temperature=temperature,
                max_tokens=max_tokens,
                wrap_data=True,          # 安全加固
                retries=2,
                use_cache=use_cache,     # P1-2
                usage_site=usage_site or None,  # A4.4/SP8: 成本台账调用点
            )
            await self._record_model_result(model, True)
            return result
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            await self._record_model_result(model, False, str(e))
            fallback_model = await self._get_next_model()
            if fallback_model != model:
                logger.warning(f"🔄 模型 {model} 失败，切换到 {fallback_model}")
                try:
                    client = get_llm_client(force_new=False, models=[fallback_model])
                    result = await client.ask(
                        prompt,
                        system=system,
                        temperature=temperature,
                        max_tokens=max_tokens,
                        wrap_data=True,
                        retries=1,
                        usage_site=usage_site or None,
                    )
                    await self._record_model_result(fallback_model, True)
                    return result
                except Exception as e2:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    await self._record_model_result(fallback_model, False, str(e2))
                    try:
                        client, provider_key, model_from_balancer = await self.balancer.get_client()
                        result = await client.ask(
                            prompt,
                            system=system,
                            temperature=temperature,
                            max_tokens=max_tokens,
                            wrap_data=True,
                            retries=1,
                            usage_site=usage_site or None,
                        )
                        await self._record_model_result(model_from_balancer, True)
                        # ⚠️ 2026-10-07（T2-4）：`provider_key` 是 `get_client()` 一并返回的，
                        # 原先取到后**从未被引用** ⇒ 这条路径的成败**不回写 balancer 账**。
                        # 现补回写（`provider_key` 来自真实选择，不会误记）。
                        try:
                            await self.balancer.record_result(provider_key, True)
                        except Exception:  # noqa: BLE001 - 记账绝不阻断
                            logger.debug("balancer 记账失败（忽略）")
                        return result
                    except Exception as e3:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                        await self._record_model_result(fallback_model_name, False, str(e3))
                        # ⚠️ 2026-10-07（T2-4）：失败侧同样补回写，
                        # 否则"失败"永远进不了冷却统计（T2-1 的健康反馈缺口）。
                        try:
                            await self.balancer.record_result(provider_key, False)
                        except Exception:  # noqa: BLE001 - 记账绝不阻断
                            logger.debug("balancer 记账失败（忽略）")
                        raise RuntimeError(f"所有模型调用失败（含负载均衡器）: {e3}")
            try:
                client, provider_key, model_from_balancer = await self.balancer.get_client()
                result = await client.ask(
                    prompt,
                    system=system,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    wrap_data=True,
                    retries=1,
                    usage_site=usage_site or None,
                )
                await self._record_model_result(model_from_balancer, True)
                # ⚠️ 2026-10-07（T2-4）：同上（主路径），provider_key 原先被丢弃。
                try:
                    await self.balancer.record_result(provider_key, True)
                except Exception:  # noqa: BLE001 - 记账绝不阻断
                    logger.debug("balancer 记账失败（忽略）")
                return result
            except Exception as e3:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                await self._record_model_result(fallback_model_name, False, str(e3))
                # ⚠️ 2026-10-07（T2-4）：失败侧同样补回写。
                try:
                    await self.balancer.record_result(provider_key, False)
                except Exception:  # noqa: BLE001 - 记账绝不阻断
                    logger.debug("balancer 记账失败（忽略）")
                raise RuntimeError(f"所有模型调用失败（含负载均衡器）: {e3}")

    def _apply_scan_profile(self) -> bool:
        """工作流10：按 ScanProfile 收窄引擎集合，并落并发/payload 深度/超时/请求预算。

        安全策略：模式未知、或收窄后一个引擎都不剩 → 保守回退全量并告警，
        绝不静默清空引擎集合（宁可多扫，不可漏扫）。
        """
        try:
            from vulnclaw.core.scan_profiles import get_profile
            try:
                prof = get_profile(self.scan_profile_name)
            except ValueError as _verr:
                # get_profile 对未登记模式 fail-closed 抛 ValueError，转成 warning 告警
                logger.warning(
                    f"未知扫描模式 {self.scan_profile_name!r}（{_verr}），忽略（保持全量引擎）"
                )
                return False
            if prof.engines:
                want = set(prof.engines)
                keep = [e for e in self.engines if getattr(e, "name", "") in want]
                if not keep:
                    logger.warning(f"模式 {prof.name} 未匹配到已注册引擎，保守回退全量")
                    return False
                self.engines = keep
                self.engine_map = {getattr(e, "name", ""): e for e in keep}
            self.scan_payload_depth = int(prof.default_payload_depth)
            self.scan_payload_depth_map = dict(prof.payload_depth)
            self.scan_concurrency = int(prof.concurrency)
            self.scan_budget_requests = int(prof.budget_requests)
            if prof.scan_timeout_s:
                try:
                    from vulnclaw.config.settings import settings
                    # PROFILE_SCAN_TIMEOUT_S>0 时覆盖模式自带墙钟（env 可调，0=不覆盖）
                    _ovr = int(settings.profile_scan_timeout_override or 0)
                    settings.max_scan_time = _ovr if _ovr > 0 else int(prof.scan_timeout_s)
                except Exception as exc:  # noqa: BLE001 - 超时覆盖失败不阻塞
                    logger.debug(f"模式超时应用失败（忽略）: {exc}")
            # ---- recon 阶段预算上界（2026-10-07）--------------------------------
            # 见docs/records/incidents/2026-10-07-recon-floor-inner-timeout-coupling.md
            #
            # 为什么需要：recon 地板在 _recompute_phase_budget 里是
            #   max(RECON_BUDGET_FLOOR_S, DEEP_RECON_TIMEOUT_S + 300)
            # **两个变量耦合** ⇒ 生产 .env(1500/1200) 下地板硬性 1500s，
            # 轻档位(low-noise/fast)也降不下来 ⇒ "最小工作量端到端验证"不可能。
            #
            # ⚠️ 为什么**必须同时压内层**：只压外层地板会造出
            # 「外层 < 内层」⇒ 深度侦察永远跑不满、外层 wait_for 先cancel，
            # 即 2026-09-21 那次事故（见 2026-09-21-inner-outer-timeout-contradiction.md）。
            #   故内层也压到「上界 - 300」，保持外层 ≥ 内层 + 300 的不变量。
            #
            # 纪律：仅在**用户显式选定档位**时生效（选档位本身就是显式意图）；
            # 缺省不选档位 ⇒ 本分支不执行 ⇒ 生产默认逐位不变（1500s 地板保持）。
            _ceil = None
            try:
                _ceil = prof.effective_recon_ceiling_s()
            except Exception:  # noqa: BLE001 - 上界推导失败不得阻断档位应用
                _ceil = None
            # PROFILE_SCAN_TIMEOUT_S 是用户对"档位墙钟"的显式覆盖 ⇒ 上界跟着它走，
            # 否则会出现「墙钟被覆盖成 120s、recon 却仍按档位 900s 排」的半生效。
            try:
                from vulnclaw.config.settings import settings as _st2
                # 2026-10-07：由 `getattr(_st2, "profile_scan_timeout_override", 0)` 改为**显式属性读取**。
                # 该字段已在 `config/settings.py:1609` 声明（`Field(0, alias="PROFILE_SCAN_TIMEOUT_S")`）
                # ⇒ 实例属性恒存在、内联默认值 0 是死代码，两种写法运行时完全等价。
                # 棘轮守卫 §TestNoNewGetattrSettingsFallback：字面量 getattr 是 `extra="ignore"` 下的
                # 静默失效通道（字段改名后不抛错、读取端永远拿兜底值）。
                _ovr2 = int(_st2.profile_scan_timeout_override or 0)
                if _ovr2 > 0 and _ceil:
                    _ceil = min(int(_ceil), _ovr2)
            except Exception:  # noqa: BLE001 - 覆盖读取失败不阻断
                pass
            if _ceil and _ceil > 0:
                self._recon_budget_ceiling_s = int(_ceil)
                # 内层同步收紧：内层 ≤ 上界 - 300（留出与生产同等的收尾余量）
                try:
                    from vulnclaw.config.settings import settings as _st
                    _inner_cap = max(60, int(_ceil) - 300)
                    # 2026-10-07：由 `getattr(_st, "deep_recon_timeout_s", 600)` 改为**显式属性读取**。
                    # 该字段已在 `config/settings.py:730` 声明（`Field(600, alias="DEEP_RECON_TIMEOUT_S")`）
                    # ⇒ pydantic 实例属性恒存在，内联默认值 600 是**死代码**，
                    # 两种写法运行时完全等价。棘轮守卫 `TestNoNewGetattrSettingsFallback`
                    # 的理由：`getattr(..., "字面量", 默认)` 在 `extra="ignore"` 下是**静默失效通道**
                    # （字段改名/删除后不抛错、IDE 不告警，读取端永远拿兜底值）。
                    _old_inner = int(_st.deep_recon_timeout_s or 600)
                    if _old_inner > _inner_cap:
                        _st.deep_recon_timeout_s = _inner_cap
                        logger.info(
                            f"🔻 recon 预算上界 {int(_ceil)}s（来自档位 {prof.name} 墙钟）："
                            f"内层 DEEP_RECON_TIMEOUT_S {_old_inner}s → {_inner_cap}s，"
                            f"外层地板同步收敛（保持 外层 ≥ 内层 + 300）"
                        )
                except Exception as exc2:  # noqa: BLE001 - 收紧失败不阻断扫描
                    logger.debug(f"recon 内层收紧失败（忽略，仍用原值）: {exc2}")
            logger.info(
                f"🎯 扫描模式 {prof.name}: 引擎 {len(self.engines)} 个 / payload 深度 "
                f"{prof.default_payload_depth} / 并发 {prof.concurrency} / 请求预算 "
                f"{prof.budget_requests or '不限'}（{prof.description}）"
            )
            return True
        except Exception as exc:  # noqa: BLE001 - 模式是增强项，失败保持全量
            logger.debug(f"扫描模式应用失败（忽略，保持全量）: {exc}")
            return False

    def _ensure_engines(self):
        engine_classes = {
            "business_logic": BusinessLogicEngine,
            "api_version_diff": APIVersionDiffEngine,
            "request_smuggling": RequestSmugglingEngine,
            "http2_ws": HTTP2WebSocketEngine,
            "cache_poison": CachePoisonEngine,
        }
        for name, cls in engine_classes.items():
            if name not in self.engine_map:
                engine = cls()
                self.engines.append(engine)
                self.engine_map[name] = engine
                logger.info(f"   ➕ 添加增强引擎: {name}")

    def _init_multi_role(self):
        try:
            session_mgr = get_session_manager()
            # 2026-10-15（P0-②）：先装载「角色 Cookie 文件」多账号。
            #   病灶：`instruction_auth._save_cookie` 把第 2..N 个账号落盘成
            #   `cookies/{domain}@{role}.json`（其 docstring 明写「供多角色越权测试引用」），
            #   但**全仓没有任何读取方** ⇒ 这些文件只写不读；用户按文档手工放
            #   `{domain}@admin.json` 也完全不生效。同时 `build_multi_role_sessions`
            #   （本模块 :91）零生产调用点，而它正是为补本方法"只建单会话"的缺口而写。
            #   必须放在 burp/浏览器分支**之前**：那两个分支命中即 `return`，
            #   放后面会让"有浏览器 Cookie 时角色文件被整段跳过"。
            #   `--instruction` 场景不受影响（`_register_role_sessions` 已写 `ins:*` 角色，
            #   实测与这里共用同一个 session_manager 单例）。
            try:
                _roles_loaded = self._load_role_cookie_files(session_mgr)
                if _roles_loaded:
                    logger.info(f"👥 多角色会话已装载 {_roles_loaded} 个（cookies 目录 @role 文件）")
            except Exception:  # noqa: BLE001 - 多角色装载失败不得阻断既有单会话流程
                audit_suppressed()
            from vulnclaw.core.auth.browser_cookie import get_browser_cookies
            domain = urlparse(self.target).netloc
            cookies = get_browser_cookies(domain)
            if cookies:
                session_mgr.set_default_cookies(cookies)
                session_mgr.add_session("default", cookie_dict=cookies)
                logger.info(f"🍪 从浏览器加载了 {len(cookies)} 个Cookie")
                return
            logger.info("ℹ️ 未检测到多角色会话，IDOR检测将跳过")
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            audit_suppressed()

    def _load_role_cookie_files(self, session_mgr) -> int:
        """从 `cookies/{domain}@{role}.json` 装载多角色会话（P0-②）。

        与 `core/auth/instruction_auth.py::_save_cookie` 的落盘布局严格对齐：
          `{domain}.json`         → 主账号（由既有浏览器分支处理，本方法**跳过**）
          `{domain}@{role}.json`  → 第 2..N 个角色（本方法装载）

        返回新装载的角色数（目录里没有匹配文件 ⇒ 0，调用方据此保持既有单会话语义）。
        设计要点：
          * 只读、无副作用：找不到/解析失败的文件逐个跳过，绝不抛给调用方；
          * 复用 `build_multi_role_sessions`（它已解决 aiohttp 头快照问题，
            用 `extra_headers` 确保 Authorization 真的进会话默认头）；
          * 文件名里的 role 片段直接作为角色名（与 `_role_suffix` 的 `@<role>` 一致）。
        """
        import json

        from vulnclaw.core.auth.instruction_auth import COOKIE_DIR

        domain = (urlparse(self.target).netloc or "").split("@")[-1].split(":")[0]
        if domain.startswith("www."):
            domain = domain[4:]
        if not domain:
            return 0
        role_tokens: Dict[str, Dict] = {}
        for path in sorted(COOKIE_DIR.glob(f"{domain}@*.json")):
            role = path.stem.split("@", 1)[1] if "@" in path.stem else ""
            if not role:
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001 - 单个坏文件跳过，不影响其余角色
                logger.debug(f"[多角色] Cookie 文件解析失败，跳过: {path.name}")
                continue
            if not isinstance(data, dict):
                continue
            cookies = data.get(domain)
            if not isinstance(cookies, dict):
                # 兼容 `{domain: {...}}` 之外的平铺形态：取第一个 dict 值
                cookies = next((v for v in data.values() if isinstance(v, dict)), None)
            if not isinstance(cookies, dict) or not cookies:
                continue
            role_tokens[role] = {"cookie": cookies}
        if not role_tokens:
            return 0
        return build_multi_role_sessions(session_mgr, role_tokens, domain=domain)

    def _finding_verify_key(self, finding: Dict) -> tuple:
        """去重 key：与 _verify_all_findings / _add_finding 口径一致。"""
        return (
            str(finding.get('url', '')),
            str(finding.get('parameter', '')),
            str(finding.get('type', '')),
            str(finding.get('method', 'unknown')),
            str(finding.get('source', '')),
            # 再加一段短 evidence hash，避免"同一 param 同 engine 不同证据"被误合并去重。
            (str(finding.get('evidence', ''))[:80]).strip(),
        )

    # -------------------------------------------------------------------------
    # 流水线验证（stream-verify）：attack 节点边出 finding 边后台 verify。
    # 触发条件：(1) 新增后累计未处理 pending >= 动态预算；或 (2) 距上次触发 >= 3 秒。
    # 收尾阶段：stop(wait_pending=True) 会等所有存量 pending 跑完再返回。
    # -------------------------------------------------------------------------
    def _stream_budget(self) -> int:
        """P3-1: 动态批大小预算。

        公式：budget = min(50, 5 + len(pending)//10)；
        再结合 rate_limiter 令牌余量自适应——余量充足(+10) 放大批次，
        余量不足(//2) 收窄，避免高并发时每秒频繁触发 AI 调用。
        """
        try:
            pending_count = len(self._pending_verify)
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            pending_count = 0
        base = min(50, self._stream_budget_n + pending_count // 10)
        tokens = 50.0
        if self.rate_limiter is not None:
            try:
                tokens = float(self.rate_limiter.available_tokens())
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                tokens = 50.0
        if tokens >= 25:
            return min(50, base + 10)
        if tokens >= 10:
            return base
        return max(1, base // 2)

    def _start_stream_verify(self) -> None:
        """启动后台流式 verify 协程（幂等）。"""
        if self._stream_started or self._stream_stopped:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            logger.debug("[StreamVerify] 当前没有运行的事件循环，跳过后台流式 verify 启动")
            return
        self._stream_started = True
        self._stream_task = loop.create_task(self._stream_verify_loop())
        logger.info(
            "🧪 [StreamVerify] 后台启动: batch≥动态预算(min(50,5+pending//10)+令牌自适应) 或 %.1fs 触发增量验证",
            self._stream_timeout_s,
        )

    async def _stop_stream_verify(self, wait_pending: bool = True) -> None:
        """停止流式 verify 协程，可选择等存量 pending 刷完。"""
        if self._stream_stopped:
            return
        if not self._stream_started or self._stream_task is None:
            self._stream_stopped = True
            if wait_pending:
                await self._stream_flush_pending(force_all=True, final_flush=True)
            return
        # 先把最后一批刷掉（含 final_flush 兜底），再停后台循环。
        if wait_pending:
            try:
                await asyncio.wait_for(self._stream_flush_pending(force_all=True, final_flush=True), timeout=float(settings.chain_flush_timeout))
            except asyncio.TimeoutError:
                logger.warning("⏰ [StreamVerify] 收尾 flush 超时（900s），强制关闭后台协程")
            except Exception as exc:  # noqa: BLE001
                self._stream_errors += 1
                logger.warning("⚠️ [StreamVerify] 收尾 flush 异常: %s", exc)
        self._stream_stopped = True
        self._stream_event.set()  # 让 wait_for 立即退出
        task = self._stream_task
        self._stream_task = None
        if task is not None and not task.done():
            task.cancel()
            try:
                await asyncio.wait_for(task, timeout=settings.request_timeout)
            except (asyncio.CancelledError, asyncio.TimeoutError, Exception):  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                audit_suppressed()
        logger.info(
            "🧪 [StreamVerify] 已停止: %s 条/%s 批处理, 去重集大小=%s, 错误=%s",
            self._stream_processed_count,
            self._stream_batches,
            len(self._stream_touched_keys),
            self._stream_errors,
        )

    async def _stream_notify_pending(self, just_added: int = 1) -> None:
        """`_execute_engine_check` 往 _pending_verify 追加 finding 后调用：唤醒后台 loop 做阈值判断。"""
        if not self._stream_started or self._stream_stopped:
            return
        # 阈值触发：当前待处理数达到动态 batch 上限 → 立即触发 flush。
        async with self._pending_verify_lock:
            pending_count = len(self._pending_verify)
            if pending_count >= self._stream_budget():
                self._stream_event.set()
                return
        # 否则 set event 让下一轮 sleep 可被打断；但通常 timeout 到点也会自动刷。
        self._stream_event.set()

    async def _stream_verify_loop(self) -> None:
        """后台协程：不断等 (budget 条件 or 3s timeout) 然后刷一批增量。"""
        try:
            while not self._stream_stopped:
                # 先尝试等 3 秒；如果 event 被设置，说明达到阈值或被显式唤醒。
                try:
                    await asyncio.wait_for(self._stream_event.wait(), timeout=self._stream_timeout_s)
                except asyncio.TimeoutError:
                    audit_suppressed()
                except asyncio.CancelledError:
                    raise
                except Exception:  # pragma: no cover - 事件 wait 本身不该抛  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    audit_suppressed()
                # 清 event 后执行一次增量 flush；如果 pending 仍然不够阈值，
                # flush 内部会按"至少取 1 条 + 已经 >= timeout_s" 的策略决定是否实际验证。
                self._stream_event.clear()
                if self._stream_stopped:
                    break
                try:
                    await self._stream_flush_pending(force_all=False, final_flush=False)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    self._stream_errors += 1
                    logger.warning("⚠️ [StreamVerify] 批次异常: %s", exc)
        except asyncio.CancelledError:
            logger.debug("[StreamVerify] 后台协程被 cancel")
            raise

    async def _stream_flush_pending(self, force_all: bool, final_flush: bool) -> None:
        """把 `_pending_verify` 中尚未被 stream 处理过的条目捞出来做增量验证。

        - `force_all=True` / `final_flush=True`：忽略 batch 阈值，一次性刷光当前全部 pending。
        - `force_all=False`：仅在 pending 累积 >= batch_size 时执行（定时触发也属于"强制刷一次"）。
        """
        # 1) 在 lock 下收集 fresh 批次，并同步标记 touched，避免并发 flush 重复处理。
        batch: List[Dict] = []
        async with self._pending_verify_lock:
            if not self._pending_verify:
                return
            if not force_all and not final_flush and len(self._pending_verify) < self._stream_budget():
                return
            for v in self._pending_verify:
                k = self._finding_verify_key(v)
                if k in self._stream_touched_keys:
                    continue
                self._stream_touched_keys.add(k)
                batch.append(v)
        if not batch:
            return

        self._stream_batches += 1
        self._stream_processed_count += len(batch)
        logger.info(
            "🧪 [StreamVerify] 增量批次 #%s: %s 条 (force_all=%s, final=%s)",
            self._stream_batches,
            len(batch),
            force_all,
            final_flush,
        )
        try:
            await self._stream_verify_batch(batch)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            self._stream_errors += 1
            logger.warning("⚠️ [StreamVerify] 批次 #%s 失败: %s", self._stream_batches, exc)

    async def _stream_verify_batch(self, batch: List[Dict]) -> None:
        """对一小批 pending 调用现有 cross-verify 流水线：
        直接复用 _verify_all_findings 入口，保证与收尾阶段完全一致的升级/HTTP/exploit 逻辑。
        为避免和 stop_stream_verify 并发时互相打架，这里再临时用 batch 替换 pending 列表。
        """
        # 保存 & 替换：让 _verify_all_findings 只处理这批增量。
        # 见 docs/records/incidents/2026-09-22-streamverify-touched-keys.md —— flush 收集批次时就已加入 `_stream_touched_keys`，而 `_verify_all_findings` 会**跳过 touched 条目** ⇒ 批次从未真正验证（"增量批次 #N: X 条"后紧跟"收尾阶段跳过 X 条"，finding 全部丢失）。故验证前临时摘除 batch keys、验证后恢复，收尾阶段仍不会重复处理。
        batch_keys = {self._finding_verify_key(v) for v in batch}
        async with self._pending_verify_lock:
            saved_pending = list(self._pending_verify)
            self._pending_verify = list(batch)
            self._stream_touched_keys -= batch_keys
            # 见 docs/records/incidents/2026-09-22-streamverify-touched-keys.md —— 摘取瞬间 pending 只剩本批次 ⇒ 进度行"发现"数字跳水（实测 110→49），日志误导；记下摘取前数量供进度行加回。
            self._verify_inflight = len(saved_pending)
        _batch_ok = False
        try:
            await self._verify_all_findings()
            _batch_ok = True
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            raise
        finally:
            async with self._pending_verify_lock:
                # Fix-3a：AI 未表态/降级（_ai_degraded）或验证异常的批次不算「已验证过」，
                # 不写 touched —— 否则收尾阶段会被 touched 过滤掉 ⇒ 永远不再重验（静默空转）。
                _recheck_needed = any(
                    bool(v.get("_ai_degraded")) or bool(v.get("_verify_failed"))
                    for v in batch
                )
                if _batch_ok and not _recheck_needed:
                    self._stream_touched_keys |= batch_keys
                    # 本批已正常走完（无降级/无异常）⇒ 清掉重验计数，后续若再降级从 0 重新计。
                    self._stream_reset_recheck_counts(batch_keys)
                elif _batch_ok and _recheck_needed:
                    # Fix-3b：降级批次**有界**重验 —— 达到上界即强制写回 touched，
                    # 否则 LLM 长期不可用时同一批会被反复捞出（2026-10-20 R12：空转 36 分钟 / 817 次重验）。
                    self._stream_apply_recheck_bound(batch_keys)
                # 合并回：保留原始 pending 的顺序（因为我们不会从中删 touched，只是为了未来 debug 完整）。
                # 注意：_verify_all_findings 内部不会清空 _pending_verify，因此这里简单 restore 即可。
                # 关键修复（漏检根因）：验证期间 phases_executor 会无锁 append 新 finding 到
                # 临时替换的 list(batch) 上，若仅重建 saved_pending 会把这些新条目静默丢弃
                # （SQLi 在批次验证窗口排队 → finally 重建后条目标记丢失 → 不进最终报告）。
                # 因此先取回临时 list 的当前内容，与 saved_pending / batch 合并去重。
                transient_items = list(self._pending_verify)
                merged: List[Dict] = list(saved_pending)
                seen_keys = {self._finding_verify_key(v) for v in merged}
                for v in [*batch, *transient_items]:
                    if self._finding_verify_key(v) not in seen_keys:
                        merged.append(v)
                        seen_keys.add(self._finding_verify_key(v))
                self._pending_verify = merged
                # 验证批次处理完毕，摘取补偿清零（进度行恢复正常口径）
                self._verify_inflight = 0


    # -------------------------------------------------------------------------
    # 有界重验（Fix-3b）—— 见 docs/records/incidents/2026-10-20-stream-verify-recheck-loop.md
    # -------------------------------------------------------------------------
    @staticmethod
    def _stream_max_recheck() -> int:
        """单条 finding 允许的重验次数上限（默认 3，<=0 时回落到 3，避免配置写 0 变成"一次都不重验"）。"""
        try:
            _n = int(settings.stream_verify_max_recheck)
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            _n = 3
        return _n if _n > 0 else 3

    def _stream_reset_recheck_counts(self, keys: Set[tuple]) -> None:
        """批次正常完成（无降级）后清零重验计数。"""
        counts = getattr(self, "_stream_recheck_counts", None)
        if not counts:
            return
        for k in keys:
            counts.pop(k, None)

    def _stream_apply_recheck_bound(self, keys: Set[tuple]) -> None:
        """降级批次的**有界**重验：达到上界的 key 强制写回 touched 并打 WARNING。

        Fix-3a（不写 touched 以便重验）修的是真缺陷，但 LLM 长时间不可用时 `_ai_degraded` 恒真，
        touched 永不回写 ⇒ 同一批 finding 被每一轮 flush 反复捞出：2026-10-20 R12 standard 实测
        verify 空转 36 分钟，去重后仅 5 个唯一 finding 却被验证 817 次。本方法给重验加硬上界，
        并把"放弃重验"**明写日志**（不静默）。
        """
        counts = getattr(self, "_stream_recheck_counts", None)
        if counts is None:
            counts = {}
            self._stream_recheck_counts = counts
        _max = self._stream_max_recheck()
        exhausted: List[tuple] = []
        for k in keys:
            counts[k] = int(counts.get(k, 0)) + 1
            if counts[k] >= _max:
                exhausted.append(k)
        if not exhausted:
            return
        self._stream_touched_keys |= set(exhausted)
        for k in exhausted:
            counts.pop(k, None)
        logger.warning(
            "⚠️ [StreamVerify] 重验达上限 %s 次，放弃继续重验 %s 个 finding（AI 持续降级/异常，如 AI 恢复需重新扫描）：%s",
            _max,
            len(exhausted),
            sorted(str(k) for k in exhausted)[:5],
        )

    @staticmethod
    def _classify_finding_verdict(finding: Dict) -> str:
        """C4-C10 三档分级：confirm / likely / suspicious。

        严格低误报优先，规则保持可解释：
        1) 硬实锤（exploited / cross_confirmed / OOB 回调）或
           高置信(高/high/>=90)且 ai_verdict=真实漏洞  -> confirm；
        2) ai_verdict=真实漏洞 且置信中等（中/medium）  -> likely（需人工复核，概率较高）；
        3) 其余（待人工复核 / 已跳过 / 预算已满 / 低优先级 / 非漏洞 / low）-> suspicious。
        """
        if finding.get("verdict"):
            return finding["verdict"]
        if (
            finding.get("exploited")
            or finding.get("cross_confirmed")
            or finding.get("oob_confirmed")
            or finding.get("collaborator_callback")
        ):
            return "confirm"
        verdict = str(finding.get("ai_verdict", ""))
        if (
            "待人工复核" in verdict
            or "已跳过" in verdict
            or "预算已满" in verdict
            or "低优先级" in verdict
        ):
            return "suspicious"
        is_real = "真实漏洞" in verdict
        conf = finding.get("confidence")
        if isinstance(conf, int) and conf >= 90:
            return "confirm"
        if isinstance(conf, str):
            base_conf = conf.split("（")[0].split(" (")[0].strip().lower()
            if base_conf in ("高", "high"):
                return "confirm" if is_real else "suspicious"
            if base_conf.startswith("中") or base_conf == "medium":
                return "likely" if is_real else "suspicious"
            return "suspicious"
        return "likely" if is_real else "suspicious"
    def _restore_finding_url(self, finding: Dict) -> None:
        """把 ``finding["url"]`` 从"注入后 URL"还原为原始端点（就地，失败静默）。

        2026-09-20 收口：约 50 处 finding 构造直接把 ``build_attack_url(...)`` 的结果写进
        ``url``（web_engines / net_engines / input_engines / framework_zero_day_engines /
        web_advanced_engines / deserialization …），下游拿它再注入一次就叠成
        ``?login_email=*?login_email=*``：既进报告与扫描候选，又可能触发客户端解析失败
        而被误当"服务端错误回显"。逐引擎改造约 50 处易漏，故在入库口单点收口。
        载荷仍保留在 ``payload``/``parameter``（复现命令由 ``build_reproduction`` 重建），不丢信息。
        """
        if not isinstance(finding, dict):
            return
        try:
            raw = str(finding.get("url") or "")
            clean = restore_original_url(
                raw,
                str(finding.get("parameter") or ""),
                str(finding.get("payload") or finding.get("attack_payload") or ""),
            )
            if clean and clean != raw:
                finding["url"] = clean
                logger.debug(f"   [URL清洗] {raw} -> {clean}")
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            audit_suppressed()

    def _funnel_bump(self, kind: str, n: int = 1, reason: str = "") -> None:
        """记录一次"命中漏斗"事件（引擎命中 / 进验证队列 / 入库 / 丢弃+原因）。

        为什么需要（2026-09-21，用户："为什么什么有用的结果都没有"）：
          实测一轮 `coverage.stats.findings_total=23`（引擎确实命中 23 条），但报告只有 2 条；
          中间 21 条的**去向完全无法回答** —— 只能靠翻日志逐段猜（本轮排查花了 6 次探查）。
          铁证方法：checkpoint DB 的 `finding` 表（P5-1 每次 `_add_finding` 都落库）只有 2 行
          ⇒ 那 21 条**从未入库**，不是"入库后被删"。
        本方法把这些事件计数，报告前由 `_funnel_summary()` 落盘
        `_runtime_cache/metrics/finding_funnel.jsonl`（每轮一行）+ 打一行 INFO 摘要，
        使"为什么没结果"从"翻日志猜"变成"看一行账"。任何异常静默，绝不阻断扫描。
        """
        try:
            f = getattr(self, "_funnel", None)
            if not isinstance(f, dict):
                # 2026-11-05：`dedup_dropped` / `stream_verified` 原先是「未知 kind」，
                # 被下面的 isinstance 判断静默吞掉 —— 于是 _add_finding 的证据级去重
                # （:1862）与收尾阶段的「已被流式验证过」这两个量在账本里**完全不存在**，
                # 对账时只能表现为"算不平的残差"。现在把它们写进默认字典，
                # 语义各自独立：dedup_dropped = 证据相同被合并（不是丢弃，是去重），
                # stream_verified = 流式阶段已经验过、收尾不必重验（不是丢弃）。
                f = {"engine_hits": 0, "queued_for_verify": 0, "published": 0,
                     "dedup_dropped": 0, "stream_verified": 0, "dropped": {}}
                self._funnel = f
            if kind == "dropped":
                _r = reason or "unknown"
                f["dropped"][_r] = int(f["dropped"].get(_r, 0)) + int(n)
            elif isinstance(f.get(kind), int):
                f[kind] += int(n)
        except Exception:  # noqa: BLE001 - 记账绝不阻断扫描
            pass

    def _pending_review_add(self, kind: str = "finding", reason: str = "", finding=None,
                            hint: str = "", extra=None) -> Optional[Dict]:
        """统一"存疑/待复核"台账入口（2026-09-21，用户："统一记录在报告里，方便 AI agent 再次验证"）。

        为什么统一：此前"扫描器自己拿不准"的信息散落且大多不可见 ——
          `bundle` 判非漏洞走 `logger.debug`；OOB"已注入未回调"仍带 verdict=confirm 混进报告；
          引擎/阶段超时只留一行 WARNING；合规拦截只打印一次；catch-all 抑制静默跳过。
          ⇒ 报告只有"结论"，没有"哪里没测到/为什么没确认"，复核无从下手。
        本方法把所有这类信息收成**一条规范化条目**（原因枚举 + 给复核 AI 的 hint + 最小复现上下文），
        随报告落盘 `report["pending_review"]` 与同目录 `needs_review_*.md/.jsonl`。
        **只记录、不改判**；任何异常静默（台账绝不阻断出报告）。
        """
        try:
            from vulnclaw.core.pending_review import build_entry

            entries = self._pending_review
            _rid = "RV-%04d" % (len(entries) + 1)
            e = build_entry(kind=kind, reason=reason, finding=finding, hint=hint,
                            extra=extra, review_id=_rid)
            entries.append(e)
            # 2026-10-24 阶段1建账本（L4）：本入口**不在入库时逐条打** report_pending ——
            # 唯一计数点在 _funnel_summary（终稿门尾部）对 _pending_review 做**报告前快照**：
            # 原因①对账口径（同一时刻对全列表数一遍，条目不会重复计）；②catch-all/gap 类
            # 汇总条目在扫描后段才补进（_collect_runtime_review_gaps），add-time 打点会漏。
            # 详见 _funnel_summary 内 report_pending 打点块。零控制流影响。
            return e
        except Exception:  # noqa: BLE001
            audit_suppressed()
            return None

    def _collect_runtime_review_gaps(self) -> None:
        """把"运行期才知道"的存疑项补进台账（报告前调用一次）：catch-all 抑制汇总。

        这些不是 finding 级事件（数量多、无单条价值），但**必须留痕**：否则"12 条 OAuth 猜测
        路径被判兜底页后静默消失"这种事，复核 AI 完全看不到（既不在漏洞列表，也不在台账）。
        """
        try:
            from vulnclaw.core.catch_all import get_suppressed

            for _host, _paths in (get_suppressed() or {}).items():
                if not _paths:
                    continue
                self._pending_review_add(
                    kind="suppressed_summary", reason="catch_all_suppressed",
                    extra={"host": _host, "count": len(_paths), "paths": list(_paths)[:40],
                           "note": "这些路径因与'不存在路径'响应同签名被判为 SPA 兜底页，未产出 finding"},
                )
        except Exception:  # noqa: BLE001
            audit_suppressed()
        # 合规拦截汇总（被拦 = 没做成的验证）：例如 exploit_verify 被拦 ⇒ 注入类漏洞永远
        # 只能停在"疑似"。不复核就无法区分"验证没过"与"根本没让验证"。
        try:
            from vulnclaw.core.danger_guard import compliance_blocks

            for _b in compliance_blocks() or []:
                self._pending_review_add(
                    kind="gap", reason="compliance_blocked",
                    extra={"op": _b.get("op"), "detail": _b.get("detail"),
                           "danger_mode": _b.get("mode"),
                           "note": "合规模式（COMPLIANCE_MODE）拦截；如需真实验证需 COMPLIANCE_MODE=0"},
                )
        except Exception:  # noqa: BLE001
            audit_suppressed()

    def _funnel_summary(self) -> None:
        """漏斗账本落盘 + 一行摘要（报告生成前调用，见 `_apply_final_review_gate` 尾部）。"""
        try:
            import json as _json
            import os as _os

            from vulnclaw.core.coverage import get_coverage_ledger

            # 报告前把"运行期才知道"的存疑项（catch-all 抑制汇总等）补进台账
            self._collect_runtime_review_gaps()

            f = self._funnel if isinstance(getattr(self, "_funnel", None), dict) else {}
            try:
                _snap = get_coverage_ledger(str(getattr(self, "target", "") or "")).snapshot()
                _cov_hits = int((( _snap.get("stats") or {}).get("findings_total")) or 0)
                # 2026-11-05：原来是**覆盖式赋值**，会把运行期 `_funnel_bump("engine_hits", …)`
                # 的加计直接抹掉（同一个量两个来源，后写的赢），于是账本里出现
                # "引擎命中 11 条 = 入库 3 + 超时 5 + 重复 1，还剩 2 条无解释"这类残差，
                # 排查时无法判断是真丢失还是记账被覆盖。改成取两者较大值：
                # 覆盖账本代表引擎侧口径，bump 代表运行期观测，任何一方更大都不该被抹平。
                f["engine_hits"] = max(int(f.get("engine_hits") or 0), _cov_hits)
            except Exception:  # noqa: BLE001
                f.setdefault("engine_hits", 0)
            f["report_findings"] = len(getattr(self, "findings", []) or [])
            # 2026-10-24 阶段1建账本：报告边界逐条打点 —— 本方法由终稿门尾部调用
            # （phases_verify._apply_final_review_gate -> _funnel_summary），此刻
            # self.findings 已是"最终待出报告集合"：最终进 vulnerabilities 的逐条打
            # report_included、进 pending_review 台账的逐条打 report_pending；
            # 与 _add_finding 的 landed / dropped 对账即可回答"入库多少、报告见多少、
            # 中间丢在哪"。emit 永不 raise，零控制流影响；task_id 显式 None（不编造）。
            try:
                _scan_task_id = getattr(self, "task_id", None)
                for _rf in (getattr(self, "findings", []) or []):
                    if not isinstance(_rf, dict):
                        continue
                    ledger_emit("report_included", task_id=_scan_task_id,
                                kind="finding",
                                engine=_rf.get("engine") or _rf.get("source"),
                                target=str(_rf.get("url") or ""),
                                param=str(_rf.get("parameter") or ""),
                                detail={"severity": _rf.get("severity"),
                                        "original_severity": _rf.get("original_severity"),
                                        "type": str(_rf.get("type") or "")[:80],
                                        "verdict": str(_rf.get("verdict") or "")[:40]})
            except Exception:  # noqa: BLE001 - 账本不得拖垮出报告
                pass
            try:
                _scan_task_id = getattr(self, "task_id", None)
                for _rp in (getattr(self, "_pending_review", []) or []):
                    if not isinstance(_rp, dict):
                        continue
                    # finding 级对账口径：kind="gap"/"suppressed_summary" 是汇总留痕，
                    # 无对应 finding、不计入"落地→报告"恒等式（与 add-time 口径注释一致）。
                    if str(_rp.get("kind") or "finding") != "finding":
                        continue
                    ledger_emit("report_pending", task_id=_scan_task_id,
                                kind="finding",
                                target=str(_rp.get("url") or ""),
                                param=str(_rp.get("parameter") or ""),
                                detail={"reason": str(_rp.get("reason") or "")[:60],
                                        "severity_claimed": _rp.get("severity_claimed"),
                                        "original_severity": _rp.get("original_severity"),
                                        "type": str(_rp.get("type") or "")[:80]})
            except Exception:  # noqa: BLE001 - 账本不得拖垮出报告
                pass
            # 2026-10-24 R33 账本修：补记「落地后蒸发」的第三去向 dropped。
            # 为什么需要（R33 实测 I4 残差恒为 +4）：入库后到出报告之间有三处会把条目
            # 从 self.findings 摘掉，且**都不打点**：
            #   ① phases_verify.py:3337 llm_judge_dedup —— 整表替换式过滤，同 (url,type)
            #      不同 parameter 的条目合并后置 None 丢弃（证据并进保留项）；
            #   ② phases_verify.py:3338 hallucination_suppress —— 整表替换式过滤，
            #      ai_verdict 精确命中 非漏洞/误报/幻觉 且非 Critical/High 的条目直接
            #      continue（不 emit、不进 pending_review）；
            #   ③ phases_report.py:783 self.findings = _kept（split_core_ineligible）
            #      —— 核心不可评分类在**报告阶段**被摘除。
            #   三者共同点：条目已 landed，但报告侧既无 report_included、又无
            #   report_pending、更无 dropped ⇒ 对账器只能报「蒸发」。此处以**入库时刻
            #   快照**为基准做差，把「入库过、但此刻既不在 findings 也不在
            #   pending_review」的条目补成 dropped(reason=removed_from_findings)。
            # 零控制流影响：纯观测，不增删 findings / 不改判定；已由 report_included /
            # report_pending 覆盖的条目自动排除（_inc_keys），不与对账器集合语义双计。
            try:
                _appended = getattr(self, "_ledger_appended", None)
                if isinstance(_appended, dict) and _appended:
                    _inc_keys = set()
                    for _raf in (getattr(self, "findings", []) or []):
                        if isinstance(_raf, dict):
                            _inc_keys.add((str(_raf.get("url") or ""),
                                           str(_raf.get("type") or ""),
                                           str(_raf.get("parameter") or "")))
                    for _rpe in (getattr(self, "_pending_review", []) or []):
                        if isinstance(_rpe, dict) and str(_rpe.get("kind") or "finding") == "finding":
                            _inc_keys.add((str(_rpe.get("url") or ""),
                                           str(_rpe.get("type") or ""),
                                           str(_rpe.get("parameter") or "")))
                    # 去重：本方法在正常/异常两条收尾路径都可能被调（orchestrator.py
                    # run() 的 try 与 except 各一次），已补记过的 key 不重复 emit。
                    _emitted = getattr(self, "_ledger_removed_emitted", None)
                    if not isinstance(_emitted, set):
                        _emitted = set()
                        self._ledger_removed_emitted = _emitted
                    _gone = [(k, v) for k, v in _appended.items()
                             if k not in _inc_keys and k not in _emitted]
                    if _gone:
                        for _gk, _gv in _gone:
                            _emitted.add(_gk)
                            ledger_emit("dropped", task_id=_scan_task_id, kind="finding",
                                        engine=(_gv or {}).get("engine"),
                                        target=_gk[0], param=_gk[2],
                                        detail={"kind": "finding",  # 对账器 I4 finding 级识别口径
                                                "reason": "removed_from_findings",
                                                "type": (_gv or {}).get("type") or _gk[1],
                                                "severity_at_landing": (_gv or {}).get("severity"),
                                                "why": "入库后被 verify 后处理/终稿门/C10 幻觉抑制"
                                                       "或报告阶段核心不可评分类摘除，既未进报告"
                                                       "也未进 pending_review（无对应打点）"})
                        logger.warning(
                            "🧾 [账本] %d 条入库项在报告前消失（既不在 vulnerabilities 也不在 "
                            "pending_review）⇒ 已逐条补 dropped(removed_from_findings): %s",
                            len(_gone), [f"{k[0]} | {k[1]} | {k[2]}" for k, _ in _gone][:5],
                        )
                        try:
                            self._funnel_bump("dropped", len(_gone), "removed_from_findings")
                        except Exception:  # noqa: BLE001 - 记账绝不阻断扫描
                            pass
            except Exception:  # noqa: BLE001 - 账本不得拖垮出报告
                pass
            f["target"] = str(getattr(self, "target", "") or "")
            f["ts"] = time.strftime("%Y-%m-%d %H:%M:%S")
            try:
                _p = FUNNEL_LEDGER_PATH or _os.path.join("_runtime_cache", "metrics", "finding_funnel.jsonl")
                _os.makedirs(_os.path.dirname(_p), exist_ok=True)
                with open(_p, "a", encoding="utf-8") as _w:
                    _w.write(_json.dumps(f, ensure_ascii=False) + "\n")
            except Exception:  # noqa: BLE001
                pass
            _drp = ", ".join(f"{k}={v}" for k, v in sorted((f.get("dropped") or {}).items())) or "无"
            # 2026-11-05：摘要行必须把 `stream_verified` / `dedup_dropped` 也打出来。
            # 原先只打五个老键，于是人读那一行永远像「对不平」—— 而这两个键本身就是
            # 解释「为什么 published + queued 小于 engine_hits」的关键：
            #   · stream_verified = 流式阶段已经验过、收尾不必重验（不是丢弃）
            #   · dedup_dropped   = 证据相同被合并（不是丢弃）
            # 不打出来，就只能去翻 JSON 才知道账是平的。零控制流影响。
            logger.info(
                "🧾 [命中漏斗] 引擎原始命中 %d ｜ 进验证队列 %d ｜ 入库 %d ｜ 报告 %d ｜ "
                "待复核台账 %d ｜ 流式已验 %d ｜ 证据去重 %d ｜ 丢弃: %s",
                f.get("engine_hits", 0), f.get("queued_for_verify", 0),
                f.get("published", 0), f.get("report_findings", 0),
                len(getattr(self, "_pending_review", []) or []),
                f.get("stream_verified", 0), f.get("dedup_dropped", 0), _drp,
            )
            # 2026-11-05：gap 恒等式在**跨口径**时必为负（副 agent 与 vulnspec 声明线的
            # finding 计入 published 但不经 coverage 记账 ⇒ 不进 engine_hits，实测
            # published=14 > engine_hits=12）。原实现 `_gap > 0` 才告警 ⇒ 负 gap 静默 ⇒
            # 下次真丢数时这个警报器也不响（等于把警报器拆了）。
            # 改成双向告警：负 gap 单独说清是口径差，不冒充「丢数」。
            _gap = int(f.get("engine_hits", 0)) - int(f.get("published", 0)) - int(f.get("queued_for_verify", 0))
            if _gap > 0:
                logger.warning(
                    "⚠️ [命中漏斗] %d 条引擎命中**既未入库也未进验证队列**（原因见上方 dropped 分布；"
                    "账本: _runtime_cache/metrics/finding_funnel.jsonl）", _gap,
                )
            elif _gap < 0:
                logger.warning(
                    "⚠️ [命中漏斗] 恒等式为负（%d）：入库+队列比引擎命中多 ⇒ 有 finding **不来自 "
                    "coverage 记账口径**（副 agent / vulnspec 声明线）。数据没丢，但两边分母不同，"
                    "别把这个负数当「多出来的条目」", _gap,
                )
        except Exception:  # noqa: BLE001 - 账本绝不阻断出报告
            pass

        try:
            from vulnclaw.core.coverage import confirmation_efficiency, confirmation_funnel_summary
            self._confirmation_funnel = confirmation_funnel_summary()
            self._confirmation_efficiency = confirmation_efficiency()
        except Exception:  # noqa: BLE001 - 插桩绝不影响出报告
            pass

    async def _confirm_oob_pending(self, wait_s: Optional[float] = None) -> Dict[str, int]:
        """OOB 盲打闭环：对 `oob_pending` finding 做一次**集中长轮询**（按 scan_id 精确配对）。

        为什么需要（2026-09-21，用户："给 OOB 盲打补证实链路"）：
          `engines/net_engines.py` 的 OOB SSRF 分支先做短轮询，未命中就返回
          `oob_pending=True` 的 Medium finding，并注释写明"交由 verify 阶段长轮询按 scan_id
          配对确认"。实测两点都不达标：
            ① verify 侧 `wait_local_oob(timeout=3)` + `_poll_collaborator_callback` 只等 3~4s
               —— 而 DNS 外带/目标排队回连常需几十秒 ⇒ 基本必然"未确认"；
            ② **未命中时 finding 原样放行**，仍带 `verdict=confirm` / `confidence=high` /
               `ai_verdict=真实漏洞` ⇒ 报告里出现"已注入、零回调"却高置信度的条目
               （人工复核确认零回调 = 误报；`core/models.py` 只打了"待确认≠已验证"的补丁，
                没管报告字段与分桶，所以报告表面仍是"已确认"）。
        本方法在报告前一次性做对：
          ① 命中（scan_id 出现在回调原文里）→ `oob_confirmed=True`、`verdict=confirm`、
             Medium→**High**（真回连才配 High）、证据追加回调原文；
          ② 无回调 → **抹掉伪装字段**（`verdict=pending_review` / `ai_verdict=待OOB确认（无回调）` /
             `confidence=low`）并移入 `pending_review` 桶，绝不留在"已确认漏洞"列表。
        `OOB_CONFIRM_WAIT_S` 控制等待秒数（默认 60；<=0 = 关闭本步，零行为变更）。异常静默。
        """
        out = {"pending": 0, "confirmed": 0, "downgraded": 0}
        try:
            _wait = float(settings.oob_confirm_wait_s or 0) \
                if wait_s is None else float(wait_s)
            if _wait <= 0:
                return out
            pend = [f for f in (getattr(self, "findings", []) or [])
                    if isinstance(f, dict) and f.get("oob_pending") and not f.get("oob_confirmed")]
            if not pend:
                return out
            out["pending"] = len(pend)
            domain = str(getattr(self, "_collaborator_domain", "") or "") or next(
                (str(f.get("oob_domain") or "") for f in pend if f.get("oob_domain")), "")
            records: list = []
            if domain:
                from vulnclaw.modules.vuln_scanner import get_interactsh_poll

                logger.info(f"📡 [OOB闭环] 对 {len(pend)} 条待确认盲打做集中长轮询"
                            f"（≤{_wait:.0f}s, domain={domain}）")
                try:
                    records = await asyncio.wait_for(
                        get_interactsh_poll(domain, timeout=int(max(1, _wait)),
                                            target=str(getattr(self, "target", "") or "")),
                        timeout=_wait + 20) or []
                except Exception as exc:  # noqa: BLE001 - 轮询异常按"未确认"处理
                    logger.warning(f"📡 [OOB闭环] 轮询异常（按未确认处理）: {exc}")
            blob = " ".join(str(r) for r in records)
            for f in pend:
                sid = str(f.get("oob_scan_id") or "")
                if sid and sid in blob:
                    f["oob_confirmed"] = True
                    f["oob_pending"] = False
                    f["verdict"] = "confirm"
                    f["confidence"] = "high"
                    if str(f.get("severity", "")).strip().capitalize() == "Medium":
                        f["severity"] = "High"
                    f["ai_verdict"] = "真实漏洞（OOB 回调已确认）"
                    f["oob_evidence"] = blob[:300]
                    out["confirmed"] += 1
                    logger.info(f"   ✅ [OOB闭环] 回调命中确认: {f.get('type')} "
                                f"(param={f.get('parameter')}, scan_id={sid})")
                else:
                    f["verdict"] = "pending_review"
                    f["confidence"] = "low"
                    f["ai_verdict"] = "待OOB确认（无回调）"
                    f["pending_review_reason"] = (
                        f"OOB 盲打已注入但 {_wait:.0f}s 内无 DNS/HTTP 回调（scan_id={sid}）")
                    f["oob_pending"] = False        # 已处理过，避免终稿门重复降级
                    # 统一台账（用户："统一记录在报告里方便 AI 再次验证"）：带上 scan_id/域名/等待时长，
                    # 复核 AI 可直接照 payload 重放并做 ≥120s 长轮询。
                    self._pending_review_add(
                        kind="finding", reason="oob_no_callback", finding=f,
                        extra={"scan_id": sid, "oob_domain": str(f.get("oob_domain") or ""),
                               "waited_s": int(_wait),
                               "note": "已注入未回调；若目标 egress 被封禁则不可证实"})
                    out["downgraded"] += 1
                    logger.warning(f"   ⚠️ [OOB闭环] 无回调 → 降级为待人工复核: {f.get('type')} "
                                   f"(param={f.get('parameter')}, scan_id={sid})")
            logger.info(f"📡 [OOB闭环] 完成: 待确认 {out['pending']} / 回调确认 {out['confirmed']}"
                        f" / 无回调降级 {out['downgraded']}")
        except Exception:  # noqa: BLE001 - 闭环失败绝不影响出报告
            audit_suppressed()
        return out

    def _dedup_key(self, finding: Dict) -> Tuple[str, str, str, str]:
        """`_seen_ut` 去重键的**绑定方法**入口（供 phases/* 里的 `self.` 调用）。

        ⚠️ 存在理由：`phases_executor` 被本模块导入，若在 phases 侧写
        `from vulnclaw.ai.v100.orchestrator import finding_dedup_key`
        会形成**模块加载期循环 import**（实测直接 SyntaxError/ImportError）。
        而 phases 的方法都由 `bind_phase_methods` 绑成实例方法
        ⇒ 走 `self._dedup_key(...)` 既零 import 成本，
        又让「唯一真源」仍是模块级的 `finding_dedup_key`。
        """
        return finding_dedup_key(finding)

    def _add_finding(self, finding: Dict, source: str = ""):
        # 见 docs/records/incidents/2026-09-19-global-scan-batch-swallowed.md —— `_execute_global_scan` 以 `_add_finding(r, engine_name)` 两参调用而原签名只有 finding ⇒ TypeError 被外层 `except Exception` 吞成"全局扫描 xxx 失败"，并中止该引擎**本批全部**结果入库（生产日志实证：cors / open_redirect / dns_security）。现改为可选 source 形参并按调用方原意回填 finding["source"]，单参调用方行为不变。
        if source and isinstance(finding, dict):
            finding.setdefault("source", source)
        # 2026-09-20：入库前统一还原"注入后的 URL"（收口点，详见 _restore_finding_url）
        self._restore_finding_url(finding)
        # 2026-10-25 P0-4：给 finding 加 **Evidence 执行锚**（可复算锚）。
        # 目的：让「这条结论由哪一版引擎代码、在哪一次请求、得到什么响应产出」可被第三方重放校验。
        # 打在 _add_finding 这一个收口点 ⇒ 14 个 _add_finding 分支全部覆盖。
        # 纯计算、零网络、零副作用；任一段缺失如实留空不编造。
        try:
            from vulnclaw.core.evidence_ref import build_evidence_ref
            finding["evidence_ref"] = build_evidence_ref(
                finding, observed_at=time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime()))
        except Exception:  # noqa: BLE001 - 锚算不出来不得影响入库
            pass
        try:
            ledger_emit("landed", task_id=None, kind="finding",
                        engine=finding.get("engine") or finding.get("source"),
                        target=str(finding.get("url") or ""),
                        param=str(finding.get("parameter") or ""),
                        source=str(finding.get("source") or ""),
                        detail={"severity": finding.get("severity"),
                                "original_severity": finding.get("original_severity"),
                                "type": str(finding.get("type") or "")[:80],
                                # P0-4：证据锚进账本，报告丢了也能从账本重放校验
                                "evidence_ref": finding.get("evidence_ref")})
        except Exception:  # noqa: BLE001 - 账本不得拖垮主流程
            pass
        # 第2点：已知负样本端点拦截（2026-09-06）。命中 negative_endpoints 的 url
        # 在落库前判误报丢弃，避免 /safe 类已知安全端点污染报告（验证层补拦截）。
        # 2026-10-20 修两个缺陷：①旧判定是**子串**（/safe 误伤 /safety、/safe-mode、/unsafe、
        #   参数值含 /safe 的真漏洞）⇒ 改为 _negative_endpoint_hit 的 path 精确比对；
        #   ②旧逻辑**无条件丢弃**，连 Critical 都只留一行 INFO ⇒ 强证据改为保留并打
        #   negative_endpoint_anomaly 标记 + WARNING（静默吞 Critical 才是最危险的自欺）。
        _neg = [x.strip() for x in (settings.negative_endpoints or "").split(",") if x.strip()]
        if _neg and _negative_endpoint_hit(str(finding.get("url", "")), _neg):
            _sev = str(finding.get("severity") or "").strip().lower()
            _strong = bool(finding.get("confirmed")) or _sev in ("critical", "high", "medium")
            if _strong:
                # 强证据落在负样本端点上：这要么是真漏洞（负样本清单过期），要么是误报，
                # 但无论哪种都必须**让人看见**，不能静默吞掉。
                finding["negative_endpoint_anomaly"] = True
                logger.warning(f"   ⚠️ [负样本异常] 强证据命中负样本端点：{finding.get('type')} sev={finding.get('severity')} @ {finding.get('url')} ⇒ 保留并标记待复核")
            else:
                logger.info(f"   [负样本] {finding.get('type')} @ {finding.get('url')} 命中负样本端点（弱证据），丢弃")
                try:
                    ledger_emit("dropped", task_id=None, kind="finding",
                                engine=finding.get("engine") or finding.get("source"),
                                target=str(finding.get("url") or ""),
                                param=str(finding.get("parameter") or ""),
                                detail={"kind": "finding",  # 对账器 I4 finding 级识别口径（scripts/ledger_reconcile.py）
                                        "reason": "negative_endpoint",
                                        "type": str(finding.get("type") or "")[:80]})
                except Exception:  # noqa: BLE001
                    pass
                try:
                    self._funnel_bump("dropped", 1, "negative_endpoint")
                except Exception:  # noqa: BLE001 - 记账绝不阻断扫描
                    pass
                return
        try:
            finding["verdict"] = self._classify_finding_verdict(finding)
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"verdict 分级失败，跳过: {exc}")
        # 2026-09-22：**结果去重（同源重复）** —— url + type 相同且**证据字符串完全相同**
        # ⇒ 视为同一条，只累加计数、不改判定口径。
        # 实测：静态特征型 DOM XSS 被 8 个字典参数各报一条（18 条实为 1 条），
        #      一轮 45 条 finding 只有 27 个唯一 (type,param) ⇒ 约 40% 是重复条目，
        #      既淹没报告也把"待复核台账"撑成噪声。合并时保留重复参数列表便于溯源。
        # 2026-09-22：**结果去重（同源重复）** —— (url, type) 相同且**证据（去动态 token 后）相同**
        # ⇒ 视为同一条，只累加计数、合并参数清单，不改判定口径。
        # 实测：静态特征型 DOM XSS 被 8 个字典参数各报一条（18 条实为 1 条）；OOB SSRF 回调带
        # 随机 token 也会炸出大量"重复"条目 ⇒ 用 _norm_evidence 归一后再比，噪声合并。
        _ev = _norm_evidence(finding.get("evidence") or "")
        _ukey = (str(finding.get("url", "")), str(finding.get("type", "")))
        if _ev:
            for _f in self.findings:
                if (str(_f.get("url", "")), str(_f.get("type", ""))) == _ukey and \
                        _norm_evidence(_f.get("evidence") or "") == _ev:
                    _f["dup_count"] = int(_f.get("dup_count") or 1) + 1
                    try:
                        _dup = _f.setdefault("dup_params", [])
                        _p = str(finding.get("parameter") or "")
                        if _p and _p not in _dup:
                            _dup.append(_p)
                    except Exception:  # noqa: BLE001
                        pass
                    try:
                        ledger_emit("dropped", task_id=None, kind="finding",
                                    engine=finding.get("engine") or finding.get("source"),
                                    target=str(finding.get("url") or ""),
                                    param=str(finding.get("parameter") or ""),
                                    detail={"kind": "finding",  # 对账器 I4 finding 级识别口径
                                            "reason": "dedup_evidence_identical",
                                            "type": str(finding.get("type") or "")[:80]})
                    except Exception:  # noqa: BLE001
                        pass
                    try:
                        self._funnel_bump("dedup_dropped", 1, "evidence_identical")
                    except Exception:  # noqa: BLE001
                        pass
                    return
        # 键口径统一走 `finding_dedup_key`（唯一真源，2026-10-08 修缺陷 B）
        key = finding_dedup_key(finding)
        if key in self._finding_keys:
            try:
                ledger_emit("dropped", task_id=None, kind="finding",
                            engine=finding.get("engine") or finding.get("source"),
                            target=str(finding.get("url") or ""),
                            param=str(finding.get("parameter") or ""),
                            detail={"kind": "finding",  # 对账器 I4 finding 级识别口径
                                    "reason": "dedup_key",
                                    "type": str(finding.get("type") or "")[:80]})
            except Exception:  # noqa: BLE001
                pass
        if key not in self._finding_keys:
            self._finding_keys.add(key)
            # 轨道2 2.1/2.2: 统一后处理（复现信息 + 双源确认标记），避免逐引擎改造
            try:
                self._enrich_finding(finding)
            except Exception as exc:  # noqa: BLE001
                logger.debug(f"finding 后处理跳过: {exc}")
            self.findings.append(finding)
            # 2026-10-24 R33 账本修：入库时刻快照（键口径与对账器 _fkey 一致的粗粒度
            # (url,type,param)）。**只记录、不改判定**；异常静默（账本绝不阻断扫描）。
            # 用途见 _funnel_summary：报告前与 self.findings 做差 ⇒ 入库过但报告里
            # 没有的条目逐条补 dropped，使「落地后蒸发」可机械对账。
            try:
                _lk = (str(finding.get("url") or ""),
                       str(finding.get("type") or ""),
                       str(finding.get("parameter") or ""))
                self._ledger_appended[_lk] = {
                    "engine": finding.get("engine") or finding.get("source"),
                    "severity": finding.get("severity"),
                    "original_severity": finding.get("original_severity"),
                    "type": str(finding.get("type") or "")[:80],
                }
            except Exception:  # noqa: BLE001 - 账本不得拖垮主流程
                pass
            self._funnel_bump("published")  # 命中漏斗：入库计数
            # 2026-10-24 阶段1建账本（L4）：本分支**不在入库时逐条打** report_included ——
            # 唯一计数点在 _funnel_summary（终稿门尾部）对 self.findings 做**报告前快照**：
            # ①对账口径（报告时刻"最终进 vulnerabilities"的集合数一遍，恒等式才闭合）；
            # ②续扫回填（_seed_resume_state 直接 findings.append 不走本方法）add-time 会漏。
            # 详见 _funnel_summary 内 report_included 打点块。零控制流影响。

            # ⚠️ 2026-10-08 修缺陷 B（High）：此处原本只回填**二元组** (url,type)，
            #   而消费侧（phases_executor 的 8 处预过滤）也按二元组比对⇒
            #   同一个 url 上「不同 parameter」的同类漏洞在**预过滤**就被整条丢弃，
            #   永远到不了上面的证据合并（L1481）与四元组判重（L1498），
            #   也永远拿不到 `_enrich_finding`（复现信息 + 双源确认）。
            #   ⇒ 键口径必须与正规去重**一致**（四元组），否则前置过滤比正规策略更粗。
            self._seen_ut.add(finding_dedup_key(finding))
            # SP16.1 回注：产出 finding → bandit 正样本（默认关，无代价）
            # K2: _bandit 在 run() 内第1669行才初始化，此前 _add_finding 可能已被全局
            # 扫描调用 → getattr 守卫，避免 AttributeError 击穿整条全局扫描线。
            if getattr(self, "_bandit", None) is not None:
                try:
                    self._bandit.record(self._bandit.key_from_finding(finding), hit=True)
                except Exception:  # noqa: BLE001
                    logger.debug("[SP16.1] bandit hit 回注失败，跳过", exc_info=True)
            # P5-1: 增量持久化 finding 到 SQLite 检查点（kill -9 不丢，续扫自动并入）
            if getattr(self, "_checkpoint", None) is not None:
                try:
                    self._checkpoint.add_finding(finding)
                except Exception:  # noqa: BLE001
                    audit_suppressed()
            # E4: 记录已确认高危/严重漏洞的参数（按大类），供早停跳过“同类”剩余引擎
            try:
                if str(finding.get('severity', '')).lower() in ('high', 'critical'):
                    _cp = (finding.get('url', ''), finding.get('parameter', ''))
                    self._confirmed_params.add(_cp)
                    self._confirmed_categories.setdefault(_cp, set()).add(
                        vuln_category(finding.get('type', '') or finding.get('engine', ''))
                    )
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                audit_suppressed()
            try:
                get_metrics().inc_vuln(
                    str(finding.get('severity', 'unknown')) or 'unknown',
                    str(finding.get('type', 'unknown')) or 'unknown',
                )
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                audit_suppressed()
            # 插件事件 #2（契约 v1，锚点②）：finding 入库后通知插件。
            # 只在真正新增（未命中判重）时派发，避免重复事件；传浅拷贝，插件不得改动主链路对象。
            dispatch_plugin_event_sync(
                "on_vuln_found",
                target=str(getattr(self, "target", "") or ""),
                finding=dict(finding),
            )
            # ============================================================
            # 2026-10-18（第 3 阶段）：finding 落地 -> 唤醒关联能力（事件驱动能力图）
            # ------------------------------------------------------------
            # 位置说明：**只在真正新增**（未命中判重）的分支里触发 —— 与上面
            # on_vuln_found 插件事件同一口径。重复落地的 finding 由外层
            # 证据合并 / 四元组判重先行拦下，故不会二次唤醒（"同一 finding 触发两次
            # 只投递一次"首先在**这一层**成立；触发器内部还有第二道双键去重）。
            # 关掉方式：CAPABILITY_TRIGGER_ENABLED=false（默认开，依据见 settings 注释）；
            # 本方法内部另有异常守卫，任何失败都不影响 finding 入库。
            # ============================================================
            self._trigger_capabilities_for_finding(finding)

            # ============================================================
            # 2026-10-19（第 4 阶段）：finding 落地 -> 附加后渗透行动卡
            # ------------------------------------------------------------
            # 超级安全员路线后渗透阶段最小闭环：确认（verdict=confirm/likely）
            # 的 finding 自动产出"后续动作清单"（**纯计划，不执行**），挂在
            # finding["post_exploit"] 上随报告出仓。纯内存 dict 附加、无副作用；
            # try/except fail-open —— AI 缺席/任何异常都不影响 finding 入库主流程。
            # ============================================================
            try:
                attach_post_exploit_playbook(finding)
            except Exception as exc:  # noqa: BLE001 - 行动卡失败绝不影响入库
                logger.debug("   [后渗透行动卡] 生成跳过（异常已忽略）: %s", exc)

    # 事件驱动能力图：finding 落地 -> 唤醒关联能力（第 3 阶段）
    # ------------------------------------------------------------------
    # 与 phases_executor._run_chain_router 的分工：
    #   · chain_router 在**阶段末**对 self.findings 做一次性串链（兜底，覆盖所有已入库发现）；
    #   · 本方法在**finding 落地当刻**唤醒（事件驱动，边扫边跟），使"链式推理"发生在
    #     调度里而不只是报告里。
    #   · 两者互补、互不替代：chain_router 仍会跑（其派发按 finding 下标去重），
    #     本方法投递的是**引擎任务**（engine_bundle / global_scan），不是链执行器。
    #
    # 三条硬约束的落点（全部在 core.capability_dispatch.trigger_finding 内实现）：
    #   ① 防风暴：状态对象按 (能力 id, finding 四元组) 去重 + 每轮/单条双层预算；
    #   ② scope：复用 core.http_client.url_in_scope（与 E5 / taskgen 同一口径）；
    #   ③ 可关闭：settings.capability_trigger_enabled（此处第一行短路）。
    def _trigger_capabilities_for_finding(self, finding: Dict) -> None:
        """把一条已入库 finding 交给触发器；投递进**既有** task_queue（幂等、fail-open）。"""
        try:
            if not settings.capability_trigger_enabled:
                return
            if not isinstance(finding, dict):
                return
            queue = getattr(self, "task_queue", None)
            if queue is None or not hasattr(queue, "add_task"):
                return
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                # 无运行中事件循环（同步调用 / 单测）：不投递。**不**在这里新建 loop —
                # 在别的线程里造 loop 只会把任务丢进一个永不运行的循环（幽灵任务）。
                return
            from vulnclaw.core.capability_dispatch import (
                FindingTriggerState,
                trigger_finding,
            )

            state = getattr(self, "_cap_trigger_state", None)
            if state is None:
                state = FindingTriggerState(
                    max_tasks=int(settings.capability_trigger_max_tasks or 0),
                    max_per_finding=int(settings.capability_trigger_max_per_finding or 1),
                )
                self._cap_trigger_state = state
            if state.budget_left <= 0:
                # 预算耗尽后不再进入触发器（连规则匹配都省掉），但每轮记一次，
                # 让"本轮还有 finding 想唤醒能力、但预算已满"在日志里可见。
                if not getattr(self, "_cap_trigger_budget_logged", False):
                    self._cap_trigger_budget_logged = True
                    logger.info(
                        "   [能力触发] 本轮预算已用尽（%s 条），后续 finding 不再唤醒能力"
                        "（CAPABILITY_TRIGGER_MAX_TASKS 可调）", state.max_tasks,
                    )
                return

            _prio_floor = int(settings.capability_trigger_priority or 8)
            _inflight = getattr(self, "_cap_trigger_tasks", None)
            if _inflight is None:
                _inflight = set()
                self._cap_trigger_tasks = _inflight

            def _enqueue(task_data: Dict, priority: int) -> None:
                # 优先级取 settings 与能力自身优先级的**较小值**：能力表里的高优先级
                # （如 sqli_data_extraction=10）不应把静态计划任务挤掉；但预算收紧时
                # 也不该被压到队尾永不执行。
                _p = max(1, min(int(priority or _prio_floor), _prio_floor))
                fut = loop.create_task(queue.add_task(task_data, _p))
                _inflight.add(fut)
                fut.add_done_callback(_inflight.discard)

            outcome = trigger_finding(
                finding,
                state=state,
                enqueue=_enqueue,
                is_sealed=lambda: bool(getattr(queue, "_production_done", False)),
            )
            if outcome.suppressed:
                _reasons: Dict[str, int] = {}
                for item in outcome.suppressed:
                    _k = str(item.get("reason") or "?")
                    _reasons[_k] = int(_reasons.get(_k, 0)) + 1
                logger.debug("   [能力触发] 未投递原因: %s", _reasons)
        except Exception as exc:  # noqa: BLE001 - 触发失败绝不影响 finding 入库 / 出报告
            logger.debug("   [能力触发] 跳过（异常已忽略）: %s", exc)

    # ------------------------------------------------------------------
    # 轨道2 2.1: PoC 复现信息（reproduction_steps + curl_command）
    # ------------------------------------------------------------------
    # 注：以下 PoC 复现/富化方法（_REPRO_EXPECTATION / _sh_quote / _expected_observation /
    # _build_repro_url / _request_cookie_header / _build_curl_command / _enrich_finding /
    # _record_engine_metric）已统一收口到 `orchestrator_findings.FindingEvidenceMixin`
    # （V100Orchestrator 已继承之），避免两份实现分叉（2026-09-24 修复）。

    async def _run_extras_block(self) -> None:
        """SH17.1：extras 阶段主体（与浏览器被动流并行，收尾合并）。

        2026-10-30 hard_lab(8090) 归因：声明线/元规则线挪到社区线（Nuclei）之前——
        实测 scan4 社区线 Nuclei 240s 超时 + 验证器冷却重试把 900s 阶段预算吃光，
        wait_for 中断时声明线尚未开跑 ⇒ 存储XSS/二次注入/DOMXSS/业务逻辑整轮零检出。
        声明线开销极小（32 候选 ≈4s）却承载 4 类 GT 检出，必须最先跑。
        """

        # 声明驱动产线（2026-09-10）：声明集覆盖老引擎够不到的注入位置
        # （原位于社区线之后；2026-10-30 前移，理由见 docstring）
        if settings.vulnspec_line_enabled:
            try:
                await self._run_vulnspec_line()
            except Exception:  # noqa: BLE001 - 声明线异常不阻断 extras
                audit_suppressed()

        # 元orphic 不变量产线（ID 越权候选为只读，零副作用）（同步前移）
        if settings.metamorphic_line_enabled:
            try:
                await self._run_metamorphic_line()
            except Exception:  # noqa: BLE001
                audit_suppressed()

        if self._enable_idor:
            # 实测教训（rest.vulnweb.com 首扫）：_scan_idor 内部任一计划线缺失
            # （如 __all__ 漏绑定）会让 AttributeError 冒泡炸掉整个 extras 块，
            # 后续 vulnspec/metamorphic/sequence 全部不跑——与其他分支一致加隔离。
            try:
                await self._scan_idor()
            except Exception:  # noqa: BLE001 - IDOR 线异常不阻断 extras 其余分支
                audit_suppressed()

        # C 方案社区线（2026-09-08）：Nuclei 社区模板通用检测，与 extras 收尾一并执行
        if (
            settings.nuclei_community_line
            or True  # _enable_idor 关闭时社区线仍可独立跑（开关单独控制，fail-closed 内部保证）
        ):
            try:
                await self._run_nuclei_community_line()
            except Exception:  # noqa: BLE001 - 社区线异常不阻断 extras
                audit_suppressed()

        if self._enable_default_creds:
            await self._check_default_creds()

        # 多步序列 / 并发竞态线（2026-09-10）：默认关闭（会真实重复提交业务动作，有副作用）
        if settings.sequence_chain_enabled:
            try:
                await self._run_sequence_chain_line()
            except Exception:  # noqa: BLE001 - 序列线异常不阻断 extras
                audit_suppressed()

        # 2026-10-30 hard_lab(8090) 归因：声明线/元规则线已前移至本函数开头
        # （社区线 Nuclei 240s 超时吃光阶段预算时声明线将整轮零跑），此处不再重复执行。

        # 2026-10-20 方案 A：这里原有五条**专项通道**直调（_run_business_logic_scan /
        # _run_api_version_scan / _run_smuggling_scan / _run_http2_ws_scan /
        # _run_cache_poison_scan）。它们是同一批引擎的第二条入口 —— 这五个引擎已在
        # taskgen 的 global_engines 目标级池里 ⇒ 同一轮双跑双计数；更严重的是专项通道
        # 只走 _add_finding、**从不进** _pending_verify ⇒ 这些 finding 永远没有 AI 裁决，
        # 永远停在 pending_review。
        # 现统一由 _execute_global_scan 承接（同时做 _add_finding + _pending_verify.append
        # + _funnel_bump + _stream_notify_pending，并按 engine_name 维护五个计数器）。
        # 原 _enable_* 开关改为**目标级纳入开关**：由 phases_taskgen 读取，决定是否把这些
        # 引擎排进 global 池（见 phases_taskgen._append_special_channel_engines）。

        if self._browser_passive_task is not None and not self._browser_passive_task.done():
            try:
                await self._browser_passive_task
            except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                logger.warning(f"⚠️ 浏览器被动爬虫任务异常: {e}")
            finally:
                self._browser_passive_task = None

    # 注: _run_verify_block / _apply_final_review_gate 已迁至 phases/phases_verify.py
    # （H 组 orchestrator 拆分），经 bind_phase_methods 绑定，此处不再保留类级副本。

    def _emit_metrics(self, report: Optional[Dict] = None) -> None:
        """G4 可观测性：扫描结束输出指标（落盘 _runtime_cache/metrics/ + 日志摘要）。"""
        try:
            import time as _t
            from vulnclaw.paths import RUNTIME_DIR
            from pathlib import Path
            from vulnclaw.core.utils import _atomic_write_json
            metrics_dir = Path(str(RUNTIME_DIR)) / "metrics"
            metrics_dir.mkdir(parents=True, exist_ok=True)
            metrics = {
                "target": self.target,
                "scan_duration_s": round(_t.time() - self._start_time, 2),
                "total_engine_calls": self._total_engine_calls,
                "total_findings": len(self.findings),
                "ai_cost_usd": self._ai_cost_usd(),
                "engine_metrics": self._engine_metrics,
                "phase_timings": self._phase_timings,
                "model_stats": self._model_stats,
            }
            _atomic_write_json(metrics_dir / f"metrics_{_t.strftime('%Y%m%d_%H%M%S')}.json", metrics)
            logger.info(
                f"📊 扫描指标已落盘 metrics/: 引擎调用 {metrics['total_engine_calls']} 次 / "
                f"命中 {metrics['total_findings']} / 耗时 {metrics['scan_duration_s']}s"
            )
        except Exception as _me:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"指标落盘失败（不影响扫描）: {_me}")

    def _ai_cost_usd(self) -> float:
        """C1 成本核算：从 LLM 客户端单例的 TokenBudget 取累计成本（美元）。"""
        try:
            from vulnclaw.ai.core import get_llm_client
            client = get_llm_client()
            return round(float(getattr(client.budget, "cost_estimate", 0.0)), 4)
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return 0.0

    def _maybe_trip_cost_breaker(self) -> None:
        """C3: AI 成本预算熔断。扫描阶段累计成本超预算则降级为纯引擎模式（ai_mode=0），防失控。

        2026-10-16 降档扩展：AI_COST_DEGRADE_MODELS 非空时，超预算**先降档**——把模型池
        换成降档池并给便宜模型 3 倍新预算，AI 层继续工作（验证层退便宜模型而非消失）；
        只有降档池为空、或已在降档池上再次超预算时，才走原 ai_mode=0 全关路径。
        降档幂等（只发生一次）；降档池为空 ⇒ 行为与旧版逐字节一致（默认零行为变化）。
        """
        if not settings.ai_cost_circuit_breaker:
            return
        try:
            cost = self._ai_cost_usd()
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return
        if cost > settings.ai_cost_budget_usd:
            degrade_pool = list(settings.ai_cost_degrade_models or [])
            current_pool = self._get_model_pool()
            already_degraded = bool(degrade_pool) and current_pool == [
                m for m in degrade_pool if m in current_pool
            ] and bool(current_pool)
            if degrade_pool and not already_degraded and not self._cost_degrade_applied:
                # 降档：换池 + 预算放大 3 倍，AI 层继续跑（不是全关）
                self._cost_degrade_applied = True
                settings.ai_models = list(degrade_pool)
                settings.ai_cost_budget_usd = settings.ai_cost_budget_usd * 3
                logger.info(
                    f"🔻 [C3 降档] AI 累计成本 ${cost:.4f} 超预算 "
                    f"${settings.ai_cost_budget_usd / 3:.4f}，降档到模型池 "
                    f"{degrade_pool} 继续（新预算 ${settings.ai_cost_budget_usd:.4f}）"
                )
                return
            logger.warning(
                f"💸 [C3 熔断] AI 累计成本 ${cost:.4f} 超预算 "
                f"${settings.ai_cost_budget_usd:.4f}，降级为纯引擎模式（ai_mode=0）"
            )
            settings.ai_mode = 0

    def _maybe_trip_ai_unavailable_breaker(self) -> bool:
        """AI 整体不可用 => verify 阶段整体确定性降级（2026-10-20 P0，R12 空转 36 分钟）。

        R12 事故复盘：LLM 全程不可用（供应商连续失败进入冷却）时，verify 仍对每条
        finding 逐条发起 AI 请求，每次都要等满超时再回落，单轮空转 36 分钟，而且
        日志里看不到「本轮 AI 整体缺席」这个事实，只能看到每条 finding 各自降级。

        本方法在 verify 阶段入口做**一次性**判定：
          - 全部供应商都处于冷却（available=False 且 cooldown_remaining > 0），
            且模型级熔断器里没有任何 CLOSED 项
          => 判定「本轮 AI 整体不可用」，把 verify 的 AI 能力整体降级为确定性链路
             （HTTP 技术验证 / OOB 回调 / 本地规则 / probe），并 logger.warning +
             待复核台账记账；**不丢任何 finding、不改任何 severity / verdict**。

        判据源都是只读快照（不会触发冷却恢复、强制恢复或 HALF_OPEN 转换）：
          - ProviderBalancer.get_stats()（src 内原本零消费点）
          - provider_failover.get_provider_failover().get_status()（同样零消费点）
        阈值沿用 provider_failover 既有常量，不新增 settings 配置项。

        fail-safe：任何异常都被吞掉并退化为「保持原行为」，绝不阻断 verify 阶段。
        """
        if getattr(self, "_ai_unavailable_degraded", False):
            return False
        try:
            from vulnclaw.ai.provider_failover import (
                DEFAULT_FAILURE_THRESHOLD,
                DEFAULT_TIMEOUT_SECONDS,
                get_provider_failover,
            )

            balancer = getattr(self, "balancer", None)
            stats = {}
            if balancer is not None:
                try:
                    stats = dict(balancer.get_stats() or {})
                except Exception:  # noqa: BLE001 - [default_val] 指标不可读时置空表，不中断扫描
                    stats = {}
            if not stats:
                # 拿不到健康快照 => 不做任何判定，保持原行为（fail-safe）
                return False

            down = {k: v for k, v in stats.items() if not v.get("available", True)}
            if len(down) < len(stats):
                # 还有可用供应商 => 不是整体不可用
                return False
            try:
                cooldown_remaining = max(
                    float(v.get("cooldown_remaining") or 0.0) for v in down.values()
                )
            except Exception:  # noqa: BLE001 - [default_val] 冷却剩余不可读时置 0
                cooldown_remaining = 0.0
            if cooldown_remaining <= 0.0:
                # 全挂但都不在冷却窗口（异常态）=> 不判定
                return False

            # 模型级熔断：只要还有 CLOSED 熔断器，就认为仍有模型可用
            try:
                breakers = dict(get_provider_failover().get_status() or {})
            except Exception:  # noqa: BLE001 - [default_val] 熔断器状态不可读时置空
                breakers = {}
            if breakers and any(str(b.get("state")) == "CLOSED" for b in breakers.values()):
                return False

            # ---------- 判定：本轮 AI 整体不可用 ----------
            affected = len(getattr(self, "findings", []) or [])
            degraded_caps = [
                "verify LLM 交叉投票(_verify_cross)",
                "verify 批量粗判(_verify_cross_batch)",
                "C9 去重判定",
                "verify 阶段一切 LLM 调用",
            ]
            self._ai_unavailable_degraded = True
            self._ai_unavailable_since = time.monotonic()
            logger.warning(
                f"🚨 [AI 熔断] 本轮 AI 整体不可用（{len(down)}/{len(stats)} 个供应商"
                f"全部处于冷却，模型级熔断器无一 CLOSED）=> verify 整体降级为确定性链路。"
                f"降级能力：{'、'.join(degraded_caps)}；"
                f"剩余冷却：{cooldown_remaining:.0f}s"
                f"（单供应商冷却阈值 {DEFAULT_TIMEOUT_SECONDS}s，"
                f"熔断失败阈值 {DEFAULT_FAILURE_THRESHOLD} 次）；"
                f"受影响 finding：{affected} 条（改走 HTTP 技术验证/OOB/本地规则，"
                f"不丢 finding、不改等级）。"
            )
            try:
                self._pending_review_add(
                    kind="gap",
                    reason="ai_unavailable_for_round",
                    hint=(
                        f"本轮全部 AI 供应商处于冷却（连续失败达熔断阈值 "
                        f"{DEFAULT_FAILURE_THRESHOLD} 次），verify 已整体降级为"
                        f"确定性链路（HTTP 技术验证/OOB/本地规则），涉及 "
                        f"{affected} 条 finding；LLM 交叉投票缺席不等于误报。"
                    ),
                    extra={
                        "degraded_capabilities": degraded_caps,
                        "providers_total": len(stats),
                        "providers_down": len(down),
                        "cooldown_remaining_s": int(cooldown_remaining),
                        "failure_threshold": int(DEFAULT_FAILURE_THRESHOLD),
                        "cooldown_seconds": int(DEFAULT_TIMEOUT_SECONDS),
                        "affected_findings": int(affected),
                    },
                )
            except Exception:  # noqa: BLE001 - [best_effort] 降级事件打点失败不得影响降级决策本身
                pass

            # 让 verify 内部走既有确定性降级链：_llm_degraded=True 会命中
            # phases_verify 的「本地兜底」分支（HTTP 技术验证/OOB/本地规则），
            # 批量粗判返回 None（不 consume 预算），_ask_ai 快速失败避免
            # 其它 verify/report 阶段的 AI 调用再各自等满超时。
            if getattr(self, "rate_limiter", None) is None:
                # phases_verify 的降级日志会读 self.rate_limiter.current_qps
                try:
                    self.rate_limiter = get_rate_limiter(
                        getattr(self, "initial_qps", None) or 3
                    )
                except Exception:  # noqa: BLE001 - [best_effort] 限流器重建失败时仍标记降级，不中断
                    pass
            self._llm_degraded = lambda: True

            async def _ai_unavailable_batch_stub(*args, **kwargs):
                logger.debug("   [AI 熔断] 批量 AI 粗判已跳过（本轮 AI 整体不可用）")
                return None

            async def _ai_unavailable_ask_stub(*args, **kwargs):
                raise RuntimeError(
                    "本轮 AI 整体不可用（全部供应商冷却中），已跳过该次 LLM 调用"
                    "（不静默降级：见日志 [AI 熔断] 与待复核台账 ai_unavailable_for_round）"
                )

            self._verify_cross_batch = _ai_unavailable_batch_stub
            self._ask_ai = _ai_unavailable_ask_stub
            return True
        except Exception as exc:  # noqa: BLE001 - 可用性判定异常只记 debug，保持原行为不误熔断
            logger.debug(f"[AI 熔断] 可用性判定异常，保持原行为: {exc}")
            return False

    def _save_incremental_state(self) -> None:
        """E1: 增量扫描——把本次已扫 (engine, target, param) 落盘，供下次运行跳过。"""
        try:
            if not settings.incremental_scan:
                return
            _ip = settings.incremental_state_file or ""
            if not _ip:
                return
            from pathlib import Path
            from vulnclaw.core.utils import _atomic_write_json
            _data = [list(k) for k in self._incremental_scanned]
            _atomic_write_json(Path(_ip), _data)
        except Exception as _e:  # noqa: BLE001
            logger.debug(f"   [增量] 状态保存失败（忽略）: {_e}")

    async def _save_target_profile_a32(self) -> None:
        """A3.2: 目标画像持久化——recon brief → 指纹画像落库，下次增量只测变化面。

        复用 IncrementalSaver.save_target_profile（此前零调用的预留 API）。
        只在 incremental_scan 开启时写入；失败静默（不影响扫描主流程）。
        """
        try:
            if not settings.incremental_scan:
                return
            brief = getattr(self, "_recon_brief", None)
            if not brief:
                return
            from vulnclaw.core_modules.asset_profile import build_asset_profile, save_profile

            profile = build_asset_profile(self.target, brief)
            await save_profile(self.target, profile)
            logger.info(
                f"   🗃️ [A3.2] 目标画像已落库: {len(profile.get('assets', {}))} 个端点指纹"
                f"（TTL {settings.asset_profile_ttl_hours}h）"
            )
        except Exception as _e:  # noqa: BLE001
            logger.debug(f"   [A3.2] 画像保存失败（忽略）: {_e}")

    async def _run_agent_coordinator(self) -> None:
        """P2-1: 多智能体协调器（strix 式可寻址 agent 树）——可选增强通道。

        默认关闭（settings.agent_coordinator_enabled=False），开启后作为主链路之外的
        补充深扫：把目标交给 AgentCoordinator 派生 recon/analysis/exploit/verify 子 agent
        并发执行，复用确定性引擎（Tier-1）并把发现合并进 findings。任何异常都被吞掉，
        绝不影响主链路出报告。
        """
        if not settings.agent_coordinator_enabled:
            return
        try:
            from vulnclaw.ai.dispatcher import AgentCoordinator
            coord = AgentCoordinator(self.target, self.session)
            # P6-2: 开跑前召回目标历史经验（同指纹跨会话学习），收尾沉淀本次成果
            await coord.recall_memory()
            # ============================================================
            # 2026-09-21 P0 修复（真扫实证：44 条引擎命中 → 报告 22 条，15 条"既未入库也未进验证"）
            # ------------------------------------------------------------
            # 丢失来源就在这里：`bridge_into`（把副 agent 的 findings 并回主 findings + 黑板）
            # 原先写在 `await coord.coordinate()` **之后**，而 agent_coordinator 阶段由
            # `_run_phase_timeboxed` 的 `asyncio.wait_for` 控制预算 —— 实测该阶段 900s 超时
            # （`⏱️ [SH17.1] 阶段超时: agent_coordinator（预算 900s）`），CancelledError 从
            # `coordinate()` 抛出 ⇒ **bridge_into 永远不执行** ⇒ 副 agent 全部发现原地蒸发。
            # 对账证据：丢失的引擎恰好是协调器派发的那批工具型引擎
            #   security_headers 8 / business_logic 6 / info_leak 4 / host_header 2 / idor 1。
            # 修法：把"并回"放进 `finally` —— 任务被取消时 finally 依然执行，且 `bridge_into`
            # 是**同步**函数，在取消态下调用安全。`persist_memory` 是 async，取消态下 await 会
            # 立刻再抛 CancelledError，故用 shield + 异常静默（记忆落盘属增强项，丢了不影响出报告）。
            # ============================================================
            try:
                await coord.coordinate()
            finally:
                coord.bridge_into(self)
                logger.info("   🔀 [AgentCoordinator] 阶段收口（含超时/取消）→ 副 agent 发现已并回主链路")
                try:
                    await asyncio.shield(coord.persist_memory())
                except Exception:  # noqa: BLE001 - 记忆落盘失败不影响主链路
                    audit_suppressed()
            self._coord_dispatch_count = int(getattr(coord, "nodes", None) and len(coord.nodes) or 0)
            logger.info(
                f"🌲 [AgentCoordinator] 完成: agents={len(coord.nodes)}, "
                f"snapshot={coord.snapshot.version}, 黑板={coord.snapshot.blackboard.digest()}"
            )
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"⚠️ [AgentCoordinator] 执行失败（不影响主链路）: {e}")

    async def _feed_live_intake(self) -> None:
        """SP15.3 D4.2: recon 采集端点 -> 实时补测任务入队（开关默认关, 零行为回归）。

        仅喂 crawler 采集结果（crawled_endpoints）；浏览器被动流由各自
        写入点回注（后续增强）。评分不达标/重复注入面由 LiveIntake 内部滤除。
        """
        try:
            if not settings.live_intake_enabled:
                return
            if getattr(self, "_live_intake", None) is None:
                return
            brief = self._recon_brief or {}
            fed = 0
            # R2-A S1: 浏览器 render 流 / Burp 流量流回注的待入队任务（本轮统一入队）
            for td in drain_pending():
                await self.task_queue.add_task(td, td.get("priority", 8))
                fed += 1
            for ep in brief.get("crawled_endpoints", []) or []:
                if not isinstance(ep, dict) or not ep.get("url"):
                    continue
                params = {k: "" for k in (ep.get("params") or [])}
                tasks = self._live_intake.hit(
                    url=str(ep["url"]), source="crawl", params=params)
                if not tasks:
                    continue
                for td in tasks:
                    await self.task_queue.add_task(td, td["priority"])
                    fed += 1
            if fed:
                logger.info(f"   [SP15.3] 实时补测: 采集->任务 {fed} 条联邦入队")
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning("[SP15.3] live intake feed 失败，跳过", exc_info=True)

    async def _run_react_gated_deep_dive(self) -> None:
        """S1: ReActAgent 深挖阶段门卫入口（V100 主链路插桩，插在 taskgen 之后、全局扫描之前）。

        S1.1：deep 开启（settings.enable_react_dive，由 --deep / ENABLE_REACT_DIVE 触发）时，
              输出阶段节点日志 [S1] 深度挖掘（段前缀标识），作为深挖阶段起点节点。
        S1.2：agent 执行前过 danger_guard——deep 深挖属探测级；danger 放行配置缺失
              （默认 deny，未显式 --dangerous）时自动降级为本地确定性兜底：
              跳过 LLM 多轮深挖，但绝不中断扫描（复用 danger_guard 默认 deny=步骤跳过、
              扫描继续 语义）。
        S1.3：深挖 finding 由 orchestrator._add_finding 回写并标记 source=react_agent
              （见 phases_executor._merge_react_findings），与引擎来源（engine）区分，
              进入 verify 与报告；不破坏既有 finding 结构，source 为新增可选字段。
        """
        # ASTRA①-2: 决策漏斗计数（加性观测，零行为变更；settings.react_funnel_trace 控制）
        funnel = getattr(self, "_react_funnel", None)
        if funnel is None and settings.react_funnel_trace:
            funnel = {
                "enable_react_dive": bool(settings.enable_react_dive),
                "react_dive_force": bool(settings.react_dive_force),
                "enable_agent_roles": bool(settings.enable_agent_roles),
                "react_tool_loop": bool(settings.react_tool_loop),
                "hypothesis_ledger_enabled": bool(settings.hypothesis_ledger_enabled),
                "ai_enabled": bool(getattr(self, "_ai_enabled", False)),
                "danger_allowed": True,
                "candidates": 0,
                "dive_entered": 0,
                "agents_spawned": 0,
                "agent_reports": 0,
                "merged": 0,
            }
            self._react_funnel = funnel
        if funnel is not None:
            funnel["enable_react_dive"] = bool(settings.enable_react_dive)
            funnel["ai_enabled"] = bool(getattr(self, "_ai_enabled", False))
        if not settings.enable_react_dive:
            # 未开启 deep：保持与现状完全一致，交给 _run_react_deep_dive 打印"未开启"后返回。
            logger.info("[ASTRA①-2] ReAct 漏斗: 出口=enable_react_dive=False（阶段整体关闭）")
            return await self._run_react_deep_dive()
        logger.info(
            "[S1] 深度挖掘 阶段启动（ReActAgent 单点深度：V100=广度覆盖，ReAct=深度推理）"
        )
        if not self._deep_dive_danger_allowed():
            logger.warning(
                "[S1] 深度挖掘 danger_guard 未放行，降级为本地确定性兜底（扫描继续，不启用 LLM 深挖）"
            )
            if funnel is not None:
                funnel["danger_allowed"] = False
                logger.info("[ASTRA①-2] ReAct 漏斗: 出口=danger_guard 未放行（降级本地兜底） %s", funnel)
            return None
        return await self._run_react_deep_dive()

    def _deep_dive_danger_allowed(self) -> bool:
        """S1.2: 本地 ReAct 深挖属探测级（读响应/验证参数），默认放行。

        返回 True=放行 LLM 深挖；False=降级为本地确定性兜底。
        SP22 变更：不再套用"远程 Agent 实际攻击"审批键 remote_deep_penetrate
        （该键保留给 MCP 远程深渗透，保持默认 deny），改用非危险键 react_dive_probe
        ——danger_guard 对非危险操作恒放行并保留审计；guard 异常时仍按 deny
        降级本地兜底，绝不中断扫描。企业如需彻底关闭深挖：ENABLE_REACT_DIVE=false。
        """
        try:
            from vulnclaw.core.danger_guard import guard
            return bool(
                guard.require_approval(
                    'react_dive_probe',
                    detail=f"V100 本地 ReAct 探测级深挖 target={getattr(self, 'target', '')}",
                )
            )
        except Exception:  # noqa: BLE001
            logger.debug("[S1] danger_guard 不可用，按 deny 处理（降级本地确定性兜底）")
            return False

    # ============================================================
    # P5-1: 断点续扫阶段定义 + 阶段检查点上下文管理器
    # 阶段顺序即 run() 执行顺序；每一阶段在开始前写 start、结束后写 done，
    # 续扫时已完成阶段（index <= _resume_stage_index）整段跳过。
    # ============================================================
    _STAGES = [
        "recon",            # 侦察
        "taskgen",          # 任务生成
        "scan",             # 主扫描循环（引擎广覆盖）
        "chain_router",     # 跨引擎攻击链路由
        "react_deep_dive",  # ReAct 深挖
        "agent_coordinator",# 多智能体协调器（可选）
        "extras",           # IDOR/默认凭证/业务逻辑/... 补充扫描
        "verify",           # 验证 + 报告前收尾
        "report",           # 报告生成
    ]

    @contextlib.asynccontextmanager
    async def _stage(self, name: str):
        """阶段检查点上下文管理器。

        yield 值：True=本段实际执行；False=续扫跳过（已完成）。
        """
        idx = self._STAGES.index(name)
        if self._checkpoint is not None and self._resume and idx <= self._resume_stage_index:
            logger.info(f"♻️ [P5-1] 跳过已完成阶段: {name} (#{idx})")
            yield False
            return
        if self._checkpoint is not None:
            try:
                self._checkpoint.save_stage_start(idx, name)
            except Exception:  # noqa: BLE001
                audit_suppressed()
        try:
            yield True
        finally:
            if self._checkpoint is not None:
                try:
                    self._checkpoint.save_stage_done(idx, name)
                except Exception:  # noqa: BLE001
                    audit_suppressed()

    async def _run_phase_timeboxed(self, name: str, coro):
        """SH17.1 阶段预算：单阶段 wall-clock 超时只中断本阶段，跳过继续（不整扫报废）。
        预算随阶段工作量自适应（2026-09-06）：findings 驱动阶段∝len(findings)，
        scan∝pending，recon/taskgen∝目标数；未探出规模时回退静态 floor。
        动态值写回 self._phase_budgets[name]，供阶段内部(如 attack 内层)读取保证 内层<外层。"""
        _dyn = self._recompute_phase_budget(name)
        if _dyn and _dyn > 0:
            self._phase_budgets[name] = int(_dyn)
            logger.info(f"   [deadline] {name} 阶段预算(自适应): {self._phase_budgets[name]}s")
        budget = self._phase_budgets.get(name, 0)
        if not budget:
            return await coro
        try:
            return await asyncio.wait_for(coro, timeout=float(budget))
        except asyncio.TimeoutError:
            self._phase_timeouts_hit.append(name)
            logger.warning(f"⏱️ [SH17.1] 阶段超时: {name}（预算 {budget}s），跳过继续")
            # 统一台账：阶段被中断 ⇒ 该阶段在跑的东西**没测完**（实测 agent_coordinator 900s
            # 超时直接让 security_headers/business_logic/info_leak/host_header/idor 的产出消失）。
            # 复核 AI 需要知道"哪些阶段没跑完"，否则会把"没测到"误读成"没有问题"。
            self._pending_review_add(
                kind="gap", reason="phase_timeout",
                extra={"phase": name, "budget_s": int(budget),
                       "note": "该阶段被 wait_for 中断，阶段内产出可能不完整（不是'没漏洞'）"})
            return None

    def _recompute_phase_budget(self, name: str) -> float:
        """按阶段工作量动态重算预算，复用公共 compute_adaptive_budget。
        各阶段工作量信号：scan=待执行任务数(pending)；verify/extras/agent_coordinator/
        chain_router/react_deep_dive/report/fallback=已产 findings 数；recon/taskgen 因
        循环依赖(规模由自身发现)无开始前信号，按目标数缩放(单目标=地板)。"""
        from vulnclaw.core.target_capacity_probe import compute_adaptive_budget
        _pending = (self.task_queue.pending_count() if hasattr(self, "task_queue")
                    and hasattr(self.task_queue, "pending_count") else 0)
        _findings = len(getattr(self, "findings", []) or [])
        _targets = len(getattr(self, "targets", []) or [getattr(self, "target", "")]) or 1
        # 2026-09-21 "完整性优先"（用户："不想再扫不完整"）：引入**全局剩余时间**作兜底。
        # 起因（实测定性）：`scan` 阶段预算 = compute_adaptive_budget(启动时的 pending) —— 早期
        # pending 只有几十，算出的预算被早定死；随后 live_intake / 参数挖掘不断入队，预算早早
        # 耗尽 ⇒ 结束时队列还剩 109 个任务没跑（145 只跑 98）。现在只要全局时间还够，
        # 扫描阶段就按"剩余全局时间"给足，不再被早期采样低估。
        if not getattr(self, "_budget_epoch_ts", 0.0):
            self._budget_epoch_ts = time.time()
        _elapsed = max(0.0, time.time() - float(self._budget_epoch_ts))
        _max_scan = float(settings.max_scan_time or 3600)
        _remaining = max(0.0, _max_scan - _elapsed)
        _completeness = bool(settings.scan_completeness_mode)
        if name == "scan":
            _base = compute_adaptive_budget(_pending, cap=_max_scan) + 80
            if _completeness:
                return max(_base, _remaining)
            return _base
        if name == "recon":
            # recon 自身发现规模，开始前未知；按目标数缩放，单目标=地板
            # 大站防线（2026-09-07）：爬虫产出常在预算尾部才成批出现（audible 745 端点于
            # 239s 附近就绪），固定地板会把刚要入队的爬取掐断。floor 只是 wall-clock
            # 上限，小站提前返回不受影响，故可安全放大：单目标=地板，多目标 ×8 封顶。
            # 2026-09-19：地板由硬编码 480 改为 settings.recon_budget_floor_s（公网生产
            # 实测 480 必然截断——recon 内层含 nuclei 240s + 静态收割 300s 等，3/5 站命中
            # 阶段超时）；默认值不变=零行为变更，生产用 .env 提到 ≥900。
            _floor_seed = float(settings.recon_budget_floor_s or 480)
            # 见 docs/records/incidents/2026-09-21-inner-outer-timeout-contradiction.md —— 外层预算 < 内层 ⇒ 深度侦察预算永远用不满，且砍点恰好落在 Burp 历史入池 / 资产面收尾上（实测 3048 条流量刚入池 23 个端点就被掐）。故由代码强制 外层 ≥ 内层 + 300s，不再依赖 .env 注释里的人为纪律。
            _inner = float(settings.deep_recon_timeout_s or 600)
            _floor_seed = max(_floor_seed, _inner + 300.0)
            # ---- 2026-10-07：档位上界（显式意图才生效）--------------------------
            # ⚠️ 这两个变量**不能单独压**：只压 RECON_BUDGET_FLOOR_S 会被上面的 max()
            #    顶回 `_inner + 300`（生产 .env 1200 ⇒ 地板硬性 1500s，日志仍打 1500）。
            #    这就是"最小工作量验证跑不起来"的真因（详见
            #    docs/records/incidents/2026-10-07-recon-floor-inner-timeout-coupling.md）。
            #
            # 档位给了 scan_timeout_s 就意味着"本轮墙钟上界是这么多"⇒ recon 地板不得超过它。
            # 未选档位时 `_recon_budget_ceiling_s` 为 None ⇒ 本段不生效，生产默认不变。
            #
            # ⚠️ 取 min() 而非直接赋值：档位上界**只收紧不放宽**——
            #    若 .env 的地板本就低于档位墙钟（小靶场口径 480），保持 480 不被抬到 900。
            _ceil = getattr(self, "_recon_budget_ceiling_s", None)
            if _ceil and int(_ceil) > 0:
                _floor_seed = min(_floor_seed, float(int(_ceil)))
            _floor = _floor_seed if _targets <= 1 else min(max(240.0 * _targets, _floor_seed), 1920.0)
            return compute_adaptive_budget(_targets, worker=1, rt_ms=200.0, per_task_s=40.0, floor=_floor)
        if name == "taskgen":
            return compute_adaptive_budget(_targets, worker=1, rt_ms=200.0, per_task_s=20.0, floor=60.0)
        # findings 驱动阶段：预算∝已确认发现数
        _per = {
            "verify": 1.5, "extras": 3.0, "agent_coordinator": 4.0,
            "chain_router": 0.8, "react_deep_dive": 2.0, "report": 0.4, "fallback": 1.0,
        }.get(name, 1.0)
        _floor = float(getattr(settings, f"phase_timeout_{name}_s", 120) or 120)
        _budget = compute_adaptive_budget(_findings, worker=1, per_task_s=_per, floor=_floor)
        if _completeness:
            # 完整性优先：findings 少时原逻辑只给 floor（extras 实测被 480s 掐断，而 IDOR/竞态/
            # 不变量这些"探测类"产线恰恰在 0 finding 时仍需跑完）⇒ 至少给到
            # PHASE_TIMEOUT_MIN_S（默认 900s），上限仍是"全局剩余时间"。
            _phase_min = float(settings.phase_timeout_min_s or 900)
            _budget = max(_budget, min(_remaining, _phase_min))
        # 阶段自有配置（phase_timeout_<name>_s）是该阶段的硬上限：显式配置优先于全局
        # 完整性下限（phase_timeout_min_s）。否则 react_deep_dive(180s) 恒被抬到 ≥900s，
        # 单阶段可独吞整轮扫描（R23 实测 3h57m 僵死）。
        _phase_min_cap = float(settings.phase_timeout_min_s or 900)
        _own_cap = float(_floor or 0.0)
        if 0 < _own_cap < _phase_min_cap:
            _budget = min(_budget, _own_cap)
        return _budget

    def _coord_enabled(self, name: str) -> bool:
        """SP18: 协调阶段是否被配置启用（关闭时跳过，不写 0 假值）。"""
        if name == "chain_router":
            return bool(settings.enable_chain_router)
        if name == "react_deep_dive":
            return bool(settings.enable_react_dive)
        if name == "agent_coordinator":
            return bool(settings.agent_coordinator_enabled)
        return True

    def _record_phase_timing(self, name: str, start_ts: float) -> None:
        """把某阶段耗时记进 `_phase_timings`（**绝不抛**）。

        2026-10-07（P0-3 续）新增的**单一记账入口**。
        起因是端到端实测发现 `phase_timings` 里 **`report` 键整个缺失**
        ⇒ 报告 `unmeasured_phases` 含 `report`。

        根因是一类**同型缺陷**：`recon`/`taskgen`/`scan`/`report`
        都写成"顺序两行"——

            await self._run_phase_timeboxed(...)
            self._phase_timings[x] = time.monotonic() - _pt

        ⇒ **一旦该阶段抛异常/超时，第二行永远不执行**
        ⇒ 该段耗时**彻底消失**，台账里表现为 `0.0`
        ⇒ 读起来像"这个阶段不耗时"，真实是"没测出来"
        ⇒ 与「未执行伪装成已执行但无发现」同型。

        ⇒ 统一改为在 `finally` 里调本方法，**异常路径也记账**。
        计时失败（理论上不该发生）也不阻断主流程。
        """
        try:
            self._phase_timings[name] = time.monotonic() - float(start_ts)
        except Exception:  # noqa: BLE001 - 计时绝不阻断主流程
            logger.debug(f"[phase_timing] 记录 {name} 耗时失败（忽略）")

    async def _record_coord_timing(self, name: str, enabled_stage: bool, coro):
        """SP18: 执行协调阶段协程，仅当阶段实际启用时写入耗时与编排账本起止时间。"""
        _start = time.monotonic()
        result = await coro
        if enabled_stage and self._coord_enabled(name):
            self._phase_timings[name] = time.monotonic() - _start
            self._orchestration_stages[name] = (_start, time.monotonic())
        return result

    def orchestration_ledger(self) -> Dict:
        """SP18: 返回各协调阶段的决策摘要账本（阶段名 -> 起止/耗时/关键决策计数）。

        决策计数复用既有可观测来源：chain 路由合入的 finding 数（source=chain_router）、
        ReAct 深挖合入数（source=react_agent）、协调器派发子 agent 数（node 数）；
        无计数器时仅提供耗时，绝不新造复杂机制。
        """
        ledger: Dict[str, Dict] = {}
        stages = getattr(self, "_orchestration_stages", None) or {}
        findings = getattr(self, "findings", None) or []
        chain_routes = sum(1 for f in findings if isinstance(f, dict) and f.get("source") == "chain_router")
        dive_count = sum(1 for f in findings if isinstance(f, dict) and f.get("source") == "react_agent")
        # ASTRA①-2: 把 ReAct 漏斗计数并入 react_deep_dive 账本条目（加性观测）
        funnel = getattr(self, "_react_funnel", None)
        if funnel:
            logger.info("[ASTRA①-2] ReAct 漏斗终值: %s", funnel)
            try:
                import json as _json  # 局部导入，避免扩大模块头部依赖面
                logger.info("[ASTRA①-2] ReAct 漏斗终值(JSON): %s", _json.dumps(funnel, ensure_ascii=False))
            except Exception:  # noqa: BLE001 - 观测失败不得影响账本
                pass
        for name in ("chain_router", "react_deep_dive", "agent_coordinator"):
            if name not in stages:
                continue
            start, end = stages[name]
            entry: Dict = {"start": start, "end": end, "elapsed": end - start}
            if name == "chain_router":
                entry["chain_routes"] = chain_routes
            elif name == "react_deep_dive":
                entry["dive_count"] = dive_count
                if funnel:
                    entry["react_funnel"] = dict(funnel)
            elif name == "agent_coordinator":
                entry["agents_dispatched"] = int(getattr(self, "_coord_dispatch_count", 0) or 0)
            ledger[name] = entry
        return ledger

    def _seed_resume_state(self) -> None:
        """续扫：把断点中已落盘的发现 / 已扫三元组 / agent 记忆回填进本次运行。"""
        if self._checkpoint is None or not self._resume:
            return
        # 1) 已扫 (engine,target,param) → 主循环跳过
        try:
            done = self._checkpoint.load_done_tasks()
            if done:
                self._incremental_scanned.update(done)
                self._resume_skip_done = True
                logger.info(f"♻️ [P5-1] 已恢复 {len(done)} 个已扫 (engine,target,param)，主循环将跳过")
        except Exception as _e:  # noqa: BLE001
            logger.debug(f"[P5-1] 恢复已扫三元组失败: {_e}")
        # 2) 增量 findings → 直接并入本次 findings（避免重复工作丢失）
        try:
            loaded = self._checkpoint.load_findings()
            for f in loaded:
                # 2026-09-20：历史检查点可能存的是旧版"注入后 URL"（清洗是后加的），
                # 回填前先还原，避免脏 URL 经续扫直接进最终报告。
                self._restore_finding_url(f)
                key = (
                    f.get('url', ''), f.get('parameter', ''), f.get('type', ''),
                    f.get('method', 'unknown'),
                )
                if key not in self._finding_keys:
                    self._finding_keys.add(key)
                    self.findings.append(f)
                    # 键口径统一走唯一真源（2026-10-08 修缺陷 B）
                    self._seen_ut.add(finding_dedup_key(f))
            if loaded:
                logger.info(f"♻️ [P5-1] 已恢复 {len(loaded)} 条历史发现并入 findings")
        except Exception as _e:  # noqa: BLE001
            logger.debug(f"[P5-1] 恢复 findings 失败: {_e}")
        # 3) agent 记忆 / shared_knowledge 经验（A4.6：含 agent 记忆）
        try:
            mem = self._checkpoint.load_agent_memory("shared_knowledge")
            if isinstance(mem, dict):
                shared = self._ensure_shared_knowledge()
                shared.setdefault("experiences", [])
                for exp in (mem.get("experiences") or []):
                    shared["experiences"].append(exp)
                logger.info(f"♻️ [P5-1] 已恢复 agent 记忆（经验 {len(mem.get('experiences') or [])} 条）")
        except Exception as _e:  # noqa: BLE001
            logger.debug(f"[P5-1] 恢复 agent 记忆失败: {_e}")

    async def run(self) -> Dict:
        # 插件事件（契约 v1）全程计时基准：供 on_scan_end 的 elapsed_seconds 使用。
        # 不借用 report 阶段的局部量 `_pt`（那会把 report 段耗时误当成全扫描耗时）。
        self._plugin_scan_t0 = time.monotonic()
        # P0 修复：每次扫描开场重置 OOB 进程级状态（熔断计数/通道/域名与 session 缓存），
        # 避免上一扫描的 miss_streak 残留导致本目标带外验证永久跳过。
        try:
            reset_oob_breaker()
        except Exception:  # noqa: BLE001
            logger.debug("reset_oob_breaker 调用失败（不影响扫描）")
        # 插件事件 #1（契约 v1，锚点①）：起扫时通知已注册插件。
        # 纪律：载荷键不得越过 EVENT_PAYLOAD_V1；异常一律吞掉（插件是增强项，绝不中断扫描）。
        try:
            await dispatch_plugin_event(
                "on_scan_start",
                target=str(getattr(self, "target", "") or ""),
                profile=str(getattr(self, "scan_profile_name", "") or ""),
                engine_count=len(getattr(self, "engines", []) or []),
                scan_started_at=time.strftime("%Y-%m-%d %H:%M:%S"),
            )
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            audit_suppressed()
        # G5/AI 横幅：起扫时明示 AI 验证可用性（模型池为空 = 纯引擎模式，强告警）
        try:
            _pool_now = list(getattr(self, "_model_pool", []) or [])
            if _pool_now:
                logger.info(
                    "🔔 [AI 验证] 已启用: %d 个模型 - %s｜verify 将执行 粗筛→多模型投票→技术验证",
                    len(_pool_now), ", ".join(_pool_now[:4] + (["..."] if len(_pool_now) > 4 else []))
                )
            else:
                logger.warning(
                    "🚨 当前无可用 AI 模型（AI_MODELS 为空或未配置）——扫描将进入纯引擎模式，"
                    "误报率风险偏高，建议配置 AI_MODELS/AI_API_KEY 后再扫"
                )
        except Exception:  # noqa: BLE001
            audit_suppressed()

        # P4-3: 后台更新 Nuclei 模板（不阻塞扫描启动，收尾时回收）
        self._nuclei_update_task = None
        try:
            from vulnclaw.modules.vuln_scanner.cve_nuclei import update_nuclei_templates

            self._nuclei_update_task = asyncio.create_task(update_nuclei_templates())
        except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"Nuclei 模板更新任务未启动: {exc}")
        try:
            auto_qps, auto_tasks = await self._auto_tune()

            # SPA 检测（延迟到异步上下文执行，不阻塞 __init__）
            try:
                if getattr(self, "_spa_detector", None) is not None:
                    await self._spa_detector.detect(self.target)
            except Exception as _se:  # noqa: BLE001
                logger.debug(f"SPA 检测失败（不影响扫描）: {_se}")

            self.initial_qps = auto_qps
            self.max_tasks = auto_tasks

            self.rate_limiter = get_rate_limiter(self.initial_qps)
            self.batch_processor = BatchProcessor(max_batch_size=settings.ai_batch_size)
            self.local_filter = get_local_filter()
            self._bandit = None
            if settings.rl_bandit_enabled:
                from vulnclaw.ai.v100.bandit import ContextualBandit
                self._bandit = ContextualBandit(
                    influence=int(settings.rl_bandit_influence or 2),
                    feed_dir=str(settings.rl_bandit_feed_dir or ""),
                    # P3-⑤：跨扫描状态持久化（默认空=不落盘，行为不变）
                    state_path=str(settings.rl_bandit_state_path or ""),
                )
            self.task_queue = SmartTaskQueue(max_size=2000, bandit=self._bandit)
            self._live_intake = LiveIntake()  # SP15.3 D4.2 实时补测管线（默认关）
            # R2-A S1: 登记全局实例，供 render/Burp 采集点无 orchestrator 引用时回注
            set_live_intake(self._live_intake)

            # P5-1: 续扫——回填断点中的 findings / 已扫三元组 / agent 记忆
            self._seed_resume_state()

            self._browser_passive_task = None
            if not settings.no_passive:
                self._browser_passive_task = asyncio.create_task(self._run_browser_passive())

            self.balancer.init_clients(self.rate_limiter)

            self._model_to_provider = {}
            for provider_key, config in self.balancer.providers.items():
                if config.get("client") is not None:
                    model_name = config.get("model")
                    if model_name:
                        self._model_to_provider[model_name] = provider_key
            if self._model_to_provider:
                logger.info(f"   📋 模型-Provider映射: {self._model_to_provider}")

            try:
                loop = asyncio.get_running_loop()
                self.memory = await asyncio.wait_for(
                    loop.run_in_executor(None, get_memory),
                    timeout=60.0
                )
            except (asyncio.TimeoutError, Exception):  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                logger.warning("⚠️ ChromaDB 初始化超时，降级到内存模式")
                self.memory = None

            # DualAgent：广度（主链路 scan）+ 深度（AgentCoordinator）并行开关判定。
            # 需 dual_agent_parallel 与 agent_coordinator_enabled 同时开启；任一关闭走原串行路径。
            _dual = bool(settings.dual_agent_parallel) and self._coord_enabled("agent_coordinator")
            self._dual_agent_coord_elapsed = 0.0
            if _dual:
                logger.info("   [DualAgent] 已启用双智能体并行：广度 scan 与深度 AgentCoordinator 同时执行")
            _pt = time.monotonic()
            async with self._stage("recon"):
                # 2026-10-07（P0-3 续）：计时包进 finally。
                # 实测打脸：`phase_timings` 里 report 键**整个缺失**
                # ⇒ 端到端报告 `unmeasured_phases` 含 `report`。
                # 根因同型：recon/taskgen/scan/report 都只在**不抛异常**时记账
                # ⇒ 一超时/抛异常该段耗时**彻底消失**，读起来是"0 秒"、
                # 真实是"没测出来"（未执行伪装成已执行）。
                try:
                    await self._run_phase_timeboxed("recon", self._recon())
                finally:
                    self._record_phase_timing("recon", _pt)
            _pt = time.monotonic()
            async with self._stage("taskgen"):
                try:
                    await self._run_phase_timeboxed("taskgen", self._generate_tasks())
                finally:
                    self._record_phase_timing("taskgen", _pt)
            await self._feed_live_intake()
            async with self._stage("scan"):
                # 在任务执行之前启动流水线验证后台协程，任务边产出 finding 边验证。
                self._start_stream_verify()
                _pt = time.monotonic()
                if _dual:
                    # DualAgent：广度（10 worker 引擎扫描）与深度（AgentCoordinator
                    # recon/analysis/exploit/verify agent 树）gather 并行——
                    # 共享同一 rate_limiter / session / adaptive_concurrency（LLM 与目标双限流），
                    # 副 agent findings 经 bridge_into -> _add_finding 双重去重合并；
                    # 副 agent 受 phase_timeout_agent_coordinator_s 软截止，到点收割不拖累主链路，
                    # 汇合墙钟 = max(主链路, 副通道) 而非串行相加。
                    _t0 = time.monotonic()
                    # 2026-10-03 修**静默崩溃**（这是默认路径：dual_agent_parallel 与
                    # agent_coordinator_enabled 的声明默认值皆为 True）。原实现
                    # `await gather(..., return_exceptions=True)` **把返回的异常对象整个丢掉**，
                    # 而 _run_phase_timeboxed 只捕 TimeoutError ⇒ scan / agent_coordinator 段
                    # 任何其它异常（引擎注册崩、findings 结构错、AttributeError…）都会被吞掉，
                    # 流程继续走 chain_router→extras→verify→report ⇒ **产出一份"看起来完整"的
                    # 报告，而 scan 阶段其实整体崩了**。复核 AI 无法区分"没测到"与"没问题"。
                    # 修法沿用本文件既有台账范式（见 _run_phase_timeboxed 的 phase_timeout）：
                    # error 级留痕 + 记 pending_review(kind="gap")。
                    _gathered = await asyncio.gather(
                        self._run_phase_timeboxed("scan", self._execute_with_limiting()),
                        self._run_phase_timeboxed("agent_coordinator", self._run_agent_coordinator()),
                        return_exceptions=True,
                    )
                    for _pname, _r in zip(("scan", "agent_coordinator"), _gathered):
                        if isinstance(_r, BaseException):
                            _err = f"{type(_r).__name__}: {_r}"[:300]
                            self._phase_errors_hit.append({"phase": _pname, "error": _err})
                            logger.error(
                                f"❌ [DualAgent] {_pname} 阶段异常终止（已被 gather 收拢，"
                                f"此前会被静默丢弃）: {_err}"
                            )
                            self._pending_review_add(
                                kind="gap", reason="phase_error",
                                extra={"phase": _pname, "error": _err,
                                       "note": "该阶段异常终止，产出可能不完整（不是'没漏洞'）"},
                            )
                    self._dual_agent_coord_elapsed = time.monotonic() - _t0
                    logger.info(
                        f"   [DualAgent] 广度+深度并行汇合（副 agent 段耗时 {self._dual_agent_coord_elapsed:.0f}s）"
                    )
                else:
                    await self._run_phase_timeboxed("scan", self._execute_with_limiting())
                self._record_phase_timing("scan", _pt)

            # C3: 成本预算熔断——扫描阶段累计 AI 成本超预算则降级纯引擎模式，防失控
            self._maybe_trip_cost_breaker()

            async with self._stage("chain_router") as _ran_chain:
                # S2: 跨引擎攻击链路由——基于 S2.1 链信息把已确认发现串成后续动作
                #（SSRF->内网探测/Redis 未授权，文件上传/LFI->RCE 链）。
                await self._record_coord_timing("chain_router", _ran_chain,
                    self._run_phase_timeboxed("chain_router", self._run_chain_router()))
                # 2026-10-27 接线：`ai/v100/correlate.py` 的 AI 语义关联层自 2026-09-16
                # 写完起**从未被生产调用过**（src 内除自身定义与 __all__ 外零引用，
                # 只有 tests/test_correlate.py 直接调它 —— 单元测试恰好绕过了
                # “生产入口有没有接线”这个唯一重要的问题）。死分支守卫
                # tests/test_chain_no_dead_branch.py 已把它钉住。
                # 口径（保守，与 chain_planner 同）：correlate 产出的是**推理聚合**
                #（`verdict="likely"`、`chain_of` 溯源），不是执行证据 ⇒
                # 一律走待复核台账，**绝不** `_add_finding` 计入已验证漏洞。
                await self._run_phase_timeboxed("ai_correlate", self._run_ai_correlate())

            async with self._stage("react_deep_dive") as _ran_react:
                # S1: ReActAgent 深挖阶段（插桩点：_generate_tasks 之后、全局扫描之前）。
                # 对 engine_bundle 首次执行结果全部 low/info 或判定模糊的参数，
                # 用 ReActAgent 做多轮深度渗透（V100=广度覆盖，ReAct=单点深度）。
                # deep 触发 by --deep/ENABLE_REACT_DIVE；执行前过 danger_guard 门卫（S1.2）。
                await self._record_coord_timing("react_deep_dive", _ran_react,
                    self._run_phase_timeboxed("react_deep_dive", self._run_react_gated_deep_dive()))

            async with self._stage("agent_coordinator") as _ran_coord:
                # P2-1: 多智能体协调器（strix 式可寻址 agent 树）——可选增强通道。
                # 默认关闭，开启后作为主链路之外的补充深扫，复用确定性引擎并把发现合并进 findings。
                if _dual:
                    # DualAgent 模式：已在 scan stage 内与主链路 gather 并行执行过，
                    # 此处仅补计时/账本（_STAGES 顺序与 P5-1 checkpoint 语义保持不变，不重复执行）。
                    self._phase_timings['agent_coordinator'] = float(getattr(self, "_dual_agent_coord_elapsed", 0.0))
                    logger.info("   [DualAgent] agent_coordinator 已随 scan 并行执行，本段仅记账不重复跑")
                else:
                    await self._record_coord_timing("agent_coordinator", _ran_coord,
                        self._run_phase_timeboxed("agent_coordinator", self._run_agent_coordinator()))

            async with self._stage("extras"):
                # SH17.1：extras 阶段预算（settings.phase_timeout_extras_s），超时跳过未完成补充分支
                await self._run_phase_timeboxed("extras", self._run_extras_block())

            async with self._stage("verify"):
                # SH17.1：verify 阶段预算（settings.phase_timeout_verify_s），超时保留原始 findings
                # 2026-10-06（P0-3）：补verify 耗时记账。
                # 缺陷：`verify` 走 `_run_phase_timeboxed` 但**从不写 `_phase_timings`**
                #   （对比 recon/scan/report 都有）⇒ 阶段台账里 verify 恒为 0
                #   ⇒ 端到端实测报告显示 `unmeasured_phases` 含 verify。
                # 只加观测，不改判定/控制流（含异常路径）。
                # 2026-10-20（P0）：AI 整体不可用 => verify 整体确定性降级。
                # 只改「要不要发 LLM 请求」，不改任何 finding 等级/存废；
                # 判定失败时静默保持原行为（fail-safe）。
                self._maybe_trip_ai_unavailable_breaker()
                _verify_t0 = time.monotonic()
                try:
                    await self._run_phase_timeboxed("verify", self._run_verify_block())
                finally:
                    self._record_phase_timing("verify", _verify_t0)

            self._force_gc()
            await self._finalize_nuclei_update()
            # S3.1: 扫描收尾——把本次关键发现写入 VectorMemory（跨会话学习）
            await self._persist_scan_memory()
            self._save_incremental_state()
            # A3.2: 目标画像落库（增量扫描只测变化面的数据基础）
            await self._save_target_profile_a32()
            # P5-1: 把 shared_knowledge 经验落盘，供续扫恢复 agent 记忆（A4.6）
            if self._checkpoint is not None:
                try:
                    self._checkpoint.save_agent_memory("shared_knowledge", self._ensure_shared_knowledge())
                except Exception:  # noqa: BLE001
                    audit_suppressed()
            # 2026-09-21 OOB 盲打闭环（用户："给 OOB 盲打补证实链路"）：报告前集中长轮询 ——
            # 命中回调 → 升 High；无回调 → 抹掉 verdict=confirm/confidence=high/真实漏洞 这些
            # 伪装字段并移入 pending_review。必须先于终稿门执行，让门看到最终状态。
            await self._confirm_oob_pending()
            self._apply_final_review_gate()
            async with self._stage("report"):
                # P5-1: 收尾前把全部 findings 落盘（双保险，_add_finding 增量已覆盖）
                if self._checkpoint is not None:
                    try:
                        for f in self.findings:
                            self._checkpoint.add_finding(f)
                    except Exception:  # noqa: BLE001
                        audit_suppressed()
                _pt = time.monotonic()
                # 2026-10-07（P0-3 续）：report 计时同样放进 finally。
                # 实测打脸：`phase_timings` 里**没有 report 键**
                # ⇒ 端到端报告 `unmeasured_phases` 含 `report`
                # ⇒ 原实现只在**不抛异常**时才记账，一超时就彻底消失
                # （与 verify 的漏记同型：异常路径丢耗时）。
                try:
                    report = await self._run_phase_timeboxed("report", self._generate_report())
                finally:
                    self._record_phase_timing("report", _pt)
            # SH17.1: 实际命中的阶段超时写进报告（账本可查）
            if isinstance(report, dict):
                report["phase_timeouts"] = list(self._phase_timeouts_hit)
                report["orchestration"] = self.orchestration_ledger()
            self._emit_metrics(report)
            # P5-1: 标记正常完成（后续 --resume-scan 不会误判为可恢复断点）
            if self._checkpoint is not None:
                try:
                    self._checkpoint.mark_finished()
                except Exception:  # noqa: BLE001
                    audit_suppressed()
            # 插件事件 #3（契约 v1，锚点③）：扫描收尾时通知插件。
            # `complete` 取覆盖账本真值（账本不存在 ⇒ False），不发明 report 新键。
            # `elapsed_seconds` 用 run() 开场的全程基准（缺失时兜底为 0，不伪造耗时）。
            _cov = None
            try:
                from vulnclaw.core.coverage import get_coverage_ledger as _get_cov

                _cov = _get_cov().coverage_verdict()
            except Exception:  # noqa: BLE001 - 账本不可用时按未完成计，绝不因观测失败中断
                _cov = None
            try:
                await dispatch_plugin_event(
                    "on_scan_end",
                    target=str(getattr(self, "target", "") or ""),
                    findings_count=len(getattr(self, "findings", []) or []),
                    elapsed_seconds=float(
                        time.monotonic() - getattr(self, "_plugin_scan_t0", time.monotonic())
                    ),
                    complete=bool(_cov.get("complete")) if isinstance(_cov, dict) else False,
                )
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                audit_suppressed()
            return report
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.error(f"扫描过程中发生错误: {e}")
            import traceback
            traceback.print_exc()
            await self._finalize_nuclei_update()
            # S3.1: 扫描收尾——把本次关键发现写入 VectorMemory（跨会话学习）
            await self._persist_scan_memory()
            self._save_incremental_state()
            await self._save_target_profile_a32()
            try:
                self._emit_metrics()
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                audit_suppressed()
            self._apply_final_review_gate()
            return await self._generate_report()

    async def _finalize_nuclei_update(self) -> None:
        """P4-3: 回收 Nuclei 模板更新后台任务（最多再等 5s）。"""
        task = getattr(self, "_nuclei_update_task", None)
        if task is None:
            return
        try:
            if not task.done():
                await asyncio.wait_for(asyncio.shield(task), timeout=5)
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            task.cancel()
        finally:
            self._nuclei_update_task = None

async def run_v100_scan(target: str, session, max_tasks: int = None, initial_qps: int = None, resume: bool = False,
                        profile: str = "", adaptive: bool = False) -> Dict:
    system = V100Orchestrator(target, session, max_tasks, initial_qps, resume=resume, profile=profile,
                              adaptive=adaptive)
    return await system.run()

__all__ = ['V100Orchestrator', 'run_v100_scan']