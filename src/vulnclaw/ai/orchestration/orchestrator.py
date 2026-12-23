# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""Default scan-orchestration facade and public five-phase scan entry point.

``V100Orchestrator`` / ``run_v100_scan`` keep the historical ``v100`` code name
for API compatibility; the implementation now lives in ``ai/orchestration``.
"""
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
from vulnclaw.core.task_ledger import ledger_emit
from vulnclaw.ai.core import get_llm_client, get_memory
from .rate_limiter import get_rate_limiter
from .batch_processor import BatchProcessor
from .local_filter import get_local_filter
from .smart_queue import SmartTaskQueue
from .bandit import key_from_finding
# Round54：服务器名单（显式列举，不含 PHP/ASP.NET/Node.js 等应用栈——
# _SERVER_TOKEN_MAP 值集混有 X-Powered-By 产物，整集过滤会误杀语言经验）
_SERVER_TECH_TOKENS = frozenset({
    "Nginx", "Apache", "IIS", "Caddy", "LiteSpeed", "Tomcat", "Jetty",
    "Gunicorn", "uWSGI", "Kestrel", "OpenResty", "Envoy", "HAProxy",
    "Lighttpd", "Traefik", "WildFly", "WebLogic", "WebSphere",
})  # SP16.1 命中回注（Round29：模块级函数，修复 self._bandit.key_from_finding AttributeError 被吞）
from .provider_balancer import get_balancer
from vulnclaw.engines.input_engines import BusinessLogicEngine

# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
_ACTIVE_ORCHESTRATOR = None
# Round111: 硬墙钟 cancel 时序缺口——wait_for 先 cancel 再 deregister，scan_main 侧 dump
# 读快照时 _ACTIVE 已 None。置 None 前缓存引用，读侧 fallback 保证 partial 快照不蒸发。
_LAST_ORCHESTRATOR = None  # noqa: E501 - 下次 run 覆盖；仅作为快照兜底引用
_FINDING_SNAPSHOT_HOOKS = []


def register_finding_snapshot_hook(fn):
    """注册 finding 落地回调（供 runner 侧做节流 partial 快照）。"""
    if callable(fn) and fn not in _FINDING_SNAPSHOT_HOOKS:
        _FINDING_SNAPSHOT_HOOKS.append(fn)


def snapshot_funnel_ledger():
    """返回当前活跃扫描的命中漏斗账本快照（dict|None）；无活跃扫描/无账本返回 None。

    2026-12-07（Round86，18785 轮 SIGKILL 实证）：_funnel_summary() 只在终稿门
    （phases_verify._apply_final_review_gate 尾部）落盘，进程被硬杀时账本整轮丢失
    —— partial 快照保住了 finding 却保不住账本。此处提供账本读取口径，供
    scan_runner.write_partial_snapshot 在 partial 落盘时顺带 append 账本行，
    使"进程被杀轮"也有可对账的漏斗记录（partial_snapshot 语义标注）。
    """
    sys_ref = _ACTIVE_ORCHESTRATOR or _LAST_ORCHESTRATOR  # Round111: cancel 后 fallback
    if sys_ref is None:
        return None
    f = getattr(sys_ref, "_funnel", None)
    if not isinstance(f, dict) or not f:
        return None
    try:
        snap = dict(f)
        snap["dropped"] = dict(f.get("dropped") or {})
        snap["target"] = str(getattr(sys_ref, "target", "") or "")
        snap["ts"] = time.strftime("%Y-%m-%d %H:%M:%S")
        snap["partial_snapshot"] = True
        return snap
    except Exception:  # noqa: BLE001 - 账本快照失败不得影响 partial 报告
        return None


def snapshot_partial_findings():
    """返回当前活跃扫描已落地 + 待验证 finding 的去重副本；无活跃扫描返回 []。"""
    sys_ref = _ACTIVE_ORCHESTRATOR or _LAST_ORCHESTRATOR  # Round111: cancel 后 fallback
    if sys_ref is None:
        return []
    out, seen = [], set()
    # 2026-11-18: hard-wall dumps came out empty (testasp/juice after machine sleep)
    # because by then the rows had already been moved into _pending_review by the phase
    # timeout -- and this snapshot only read findings + _pending_verify. The review bin is
    # exactly "has evidence, not finalized", so it must travel with the dump too.
    _review_rows = []
    for _row in list(getattr(sys_ref, "_pending_review", []) or []):
        try:
            if isinstance(_row, dict) and isinstance(_row.get("finding"), dict):
                _review_rows.append(_row["finding"])
        except Exception:  # noqa: BLE001 - one bad row must not break the snapshot
            continue
    for f in (list(getattr(sys_ref, "findings", []) or [])
              + list(getattr(sys_ref, "_pending_verify", []) or [])
              + _review_rows):
        try:
            k = (str(f.get("url") or ""), str(f.get("type") or ""),
                 str(f.get("parameter") or ""))
            if k in seen:
                continue
            seen.add(k)
            out.append(dict(f))
        except Exception:  # noqa: BLE001 - Snapshots must never drag down the main process
            continue
    return out


def snapshot_pending_review():
    """硬墙钟 partial 披露用：返回当前活跃扫描 pending_review 台账条目的完整副本。

    Round99: hardwall partial 此前只经 snapshot_partial_findings 抽裸 finding，
    reason/hint/extra 审计元数据随进程死蒸发（第 15 轮 12 条静态降级条目无落盘实证）。
    与 _finds 同源单例 _ACTIVE_ORCHESTRATOR，无活跃扫描返回 []。
    """
    sys_ref = _ACTIVE_ORCHESTRATOR or _LAST_ORCHESTRATOR  # Round111: cancel 后 fallback
    if sys_ref is None:
        return []
    out = []
    for _row in list(getattr(sys_ref, "_pending_review", []) or []):
        try:
            if isinstance(_row, dict):
                out.append(dict(_row))
        except Exception:  # noqa: BLE001 - one bad row must not break the snapshot
            continue
    return out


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
    except Exception:  # noqa: BLE001 - Parsing failure must not cause finding to be discarded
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


from vulnclaw.engines.auxiliary_engines import APIVersionDiffEngine, RequestSmugglingEngine, HTTP2WebSocketEngine  # noqa: E402 - Deliberately import after env/sys.path is prefixed
from vulnclaw.engines.http_engines import CachePoisonEngine  # noqa: E402 - Deliberately import after env/sys.path is prefixed
from .phases import bind_phase_methods  # noqa: E402 - Deliberately import after env/sys.path is prefixed
from vulnclaw.core_modules.metrics import get_metrics  # noqa: E402 - Deliberately import after env/sys.path is prefixed
from vulnclaw.modules.live_intake import LiveIntake, drain_pending, set_live_intake  # noqa: E402 - Deliberately import after env/sys.path is prefixed
from vulnclaw.ai.orchestration.orchestrator_findings import FindingEvidenceMixin  # noqa: E402 - PoC enrichment methods unified to mixin (2026-09-24)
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

def _recon_wall_share(wall_total_s: float) -> float:
    """recon 阶段允许占用的墙钟比例（2026-11-19 实测回归修正）。

    为什么不能固定 40%：
      实测 testasp，墙钟 2400s ⇒ recon 拿走 960s（自身地板 1500s 也没压住），
      scan 只剩 812s，队列 pending 从 48 涨到 99 始终 drain 不完 ⇒ 召回 0/1。
      同一目标在 1834s/2053s 且 recon 份额更小时是 100%。
      ⇒ 前置阶段占比必须随墙钟缩短而下降，否则攻击段永远不够。

    口径（分段线性，两端都钉死）：
      · wall >= 5400s（1.5h+）⇒ 0.40（保持既有行为，长跑侦察有价值）；
      · wall <= 1500s          ⇒ 0.22（短跑优先保证攻击段能跑完）；
      · 中间线性插值（1500s→0.22，5400s→0.40）。
    """
    _w = float(wall_total_s or 0.0)
    if _w <= 0:
        return 0.40
    if _w >= 5400.0:
        return 0.40
    if _w <= 0:
        return 0.40
    if _w < 300.0:
        # 2026-12-08（R132 破案）：超短档 0.22 份额让 recon 只剩 33s（R132 21s 实测
        # 连静态端点收割都没跑完）。超短档给 0.40——recon 是端点候选唯一来源，
        # 侦察饿死 = 攻击段零任务（R132 sqli/xss/lfi 全零实证）。
        return 0.40
    if _w <= 1500.0:
        return 0.22
    return 0.22 + (_w - 1500.0) * (0.18 / 3900.0)


def _allocate_wall_budget(wall_total_s: float) -> Dict[str, float]:
    """R17d(2026-12-23)：墙钟硬分配——各阶段拿到的是「份额」，不再从剩余时间里抢。

    口径（WorkBuddy R17-4）：
      · wall >= 300s：recon 25% / taskgen 5% / scan 55% / verify 12% / report 3%；
      · wall <  300s：recon 20% / taskgen 5% / scan 50% / verify 15% / report 10%；
      · wall <= 0（不限）：返回空 dict，调用方走旧行为。
    两档份额之和均 == 1.0；verify+report 尾巴 >= 15%。
    """
    try:
        _w = float(wall_total_s or 0.0)
    except Exception:  # noqa: BLE001 - 坏值按不限处理
        _w = 0.0
    if _w <= 0:
        return {}
    if _w < 300.0:
        return {"recon": 0.20, "taskgen": 0.05, "scan": 0.50,
                "verify": 0.15, "report": 0.10}
    return {"recon": 0.25, "taskgen": 0.05, "scan": 0.55,
            "verify": 0.12, "report": 0.03}


def _clamp_budget_to_wall(orch, name: str, budget: float) -> float:
    """把阶段预算夹到「全局剩余墙钟」以内（2026-11-18 全局硬墙钟）。

    为什么是**模块函数**而不是方法：tests/test_phase_timeboxed.py 用
    `types.SimpleNamespace` 当 self 直接调 `_run_phase_timeboxed`（测时间盒语义），
    桩对象自然没有本类的方法；把它写成方法会让那组测试在调用点 AttributeError
    （实测：7 条全红，且与时间盒语义无关）。
    ⇒ 逻辑放在模块层，只通过 getattr 读 orch 属性（缺属性按 0 处理 = 老行为）。

    语义：
      · `_wall_deadline_ts`==0 ⇒ 不限，逐位保持旧行为；
      · report 必须留够时间（收尾预留的 40%，至少 60s）；
      · verify 在 report 之前，同样保底（收尾预留的 60%，至少 90s）；
      · 其余阶段只有「剩余 − 收尾预留」> 0 才给预算，否则返回 0 交调用方跳过并留痕。
    """
    _wall = float(getattr(orch, "_wall_deadline_ts", 0.0) or 0.0)
    if _wall <= 0:
        return budget
    _left = max(0.0, _wall - time.time())
    _reserve = float(getattr(orch, "_wall_report_reserve_s", 0.0) or 0.0)
    _tail = float(getattr(orch, "_wall_tail_s", 0.0) or 0.0)
    # R17d(2026-12-23)：硬分配——run() 已按 _allocate_wall_budget 切好份额时，
    # 各阶段只拿自己的份额（verify/report 仍受剩余墙钟夹紧）。桩对象没有
    # `_wall_shares` ⇒ 逐位回退下面的旧算法（tests 用 object.__new__ 构造桩）。
    _total = float(getattr(orch, "_wall_total_s", 0.0) or 0.0)
    _shares = getattr(orch, "_wall_shares", None)
    if _total > 0 and isinstance(_shares, dict) and _shares:
        _share = float(_shares.get(name, 0.0) or 0.0)
        if name == "report":
            _alloc = _total * _share
            return max(60.0, min(max(60.0, _alloc), _left)) if _left > 0 else 60.0
        if name == "verify":
            _alloc = _total * _share
            _cap = float(budget or 0.0) or 1e9
            return max(0.0, min(_cap, _alloc, _left))
        if _share > 0:
            _allow2 = max(0.0, _left - _reserve)
            if _allow2 <= 0:
                return 0.0
            _alloc = _total * _share
            _out = min(_alloc, _allow2)
            _cap = float(budget or 0.0)
            if _cap > 0:
                _out = min(_out, _cap)
            return _out
    if name == "report":
        _want = max(60.0, _tail * 0.4)
        return max(60.0, min(_want, _left)) if _left > 0 else 60.0
    if name == "verify":
        _want = max(90.0, _tail * 0.6)
        return max(0.0, min(float(budget or 0.0) or 1e9, _want, _left))
    _allow = max(0.0, _left - _reserve)
    if _allow <= 0:
        return 0.0
    # recon 份额按墙钟缩放，taskgen 固定 15%，其余阶段只被剩余墙钟夹。
    _total = float(getattr(orch, "_wall_total_s", 0.0) or 0.0)
    if _total > 0:
        if name == "recon":
            _share = _recon_wall_share(_total)
        elif name == "taskgen":
            _share = 0.15
        else:
            _share = None
        if _share:
            _allow = min(_allow, max(30.0, _total * _share))
            if budget and float(budget) > 0:
                return min(float(budget), _allow)
            return _allow
    if budget and float(budget) > 0:
        return min(float(budget), _allow)
    return _allow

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
        # 2026-10-20: The true value is the triplet (status, text, headers) (2026-09-19 contract normalization).
        self._normal_responses: Dict[str, Tuple[int, str, Any]] = {}
        self._normal_responses_ts: Dict[str, float] = {}
        self._normal_responses_unusable: Dict[str, float] = {}
        self._max_normal_responses = 500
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
        from vulnclaw.core.detectors.spa_detector import SpaFingerprintDetector
        spa_detector = SpaFingerprintDetector(self.session)

        for engine in self.engines:
            engine.spa_detector = spa_detector
        self._spa_detector = spa_detector

        self._ensure_engines()
        self.scan_profile_name = str(profile or "")
        self.scan_profile_applied = False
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
        self._cost_degrade_applied = False
        self._model_lock = asyncio.Lock()
        self._model_stats = {m: 0 for m in self._model_pool}
        self._model_failures = {m: 0 for m in self._model_pool}
        self._timeout_streaks: Dict[str, int] = {}  # P2-1: Count of consecutive timeouts for task type
        self.findings: List[Dict] = []
        self._pending_review: List[Dict] = []
        self._ledger_appended: Dict[tuple, Dict] = {}
        self._ledger_removed_emitted: Set[tuple] = set()
        self._finding_keys: Set[tuple] = set()
        self._seen_ut: Set[tuple] = set()
        self._pending_verify: List[Dict] = []
        self._max_pending_verify = 2000
        # Streaming verify: dynamic budget (P3-1) or 3-second timeout → trigger one incremental verify.
        self._stream_budget_n = 5
        self._stream_timeout_s = 2.0
        self._pending_verify_lock = asyncio.Lock()
        self._stream_event = asyncio.Event()
        self._stream_task: Optional["asyncio.Task[None]"] = None
        self._stream_started = False
        self._stream_stopped = False
        self._stream_recheck_counts: Dict[tuple, int] = {}
        self._stream_touched_keys: Set[tuple] = set()
        # 2026-11-18: keys abandoned at the recheck bound (AI degraded for the whole window).
        # Kept apart from _stream_touched_keys so the final flush can say *which* entries
        # genuinely never got cross-verified instead of blaming every streamed finding.
        self._stream_gave_up_keys: Set[tuple] = set()
        self._stream_processed_count = 0
        self._stream_batches = 0
        self._stream_errors = 0
        self._recon_brief: Dict = {}
        self._processed_params: set = set()
        self._confirmed_params: set = set()
        self._confirmed_categories: Dict = {}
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
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt main process
            audit_suppressed()
        self._resume = bool(resume)
        self._resume_stage_index = -1
        self._resume_skip_done = False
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
                self._checkpoint.reset()
                self._checkpoint.init_scan(scan_id="", target=self.target)
        except Exception as _e:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
            logger.warning(f"⚠️ [P5-1] 检查点存储初始化失败（降级为无持久化）: {_e}")
            self._checkpoint = None
        self._bundle_results: Dict[str, List[Dict]] = {}
        self._start_time = time.time()
        self._total_engine_calls = 0
        # G4 Observability: statistics per engine (call/hit/timeout/error/duration) + per stage duration
        self._engine_metrics: Dict[str, Dict] = {}
        self._phase_timings: Dict[str, float] = {}
        self._orchestration_stages: Dict[str, Tuple[float, float]] = {}
        self._coord_dispatch_count: int = 0
        # SH17.1 Phase budget: per-phase wall-clock limit (settings with default values; <=0 unrestricted)
        self._phase_timeouts_hit: List[str] = []
        self._phase_errors_hit: List[Dict[str, str]] = []
        self._phase_budgets: Dict[str, int] = {}
        for _n in self._STAGES:
            _b = int(getattr(settings, f'phase_timeout_{_n}_s', 0) or 0)
            if _b > 0:
                self._phase_budgets[_n] = _b
        self._direct_findings = 0
        self._browser_passive_task = None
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
            rt_ms = (time.perf_counter() - _t_probe_start) * 1000.0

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
                if h in _h:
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

            _slow_ms = int(settings.auto_tune_slow_latency_ms or 0)
            if _slow_ms > 0 and rt_ms > _slow_ms:
                _qps_before, _tasks_before = qps, tasks
                qps = min(qps, 2)
                tasks = min(tasks, 15)
                logger.warning(
                    f"      🐌 延迟降档: latency={rt_ms:.0f}ms > 阈值 {_slow_ms}ms → "
                    f"降档 qps={qps}(原 {_qps_before}), tasks={tasks}(原 {_tasks_before})"
                )

            if settings.enable_target_probe:
                try:
                    from vulnclaw.core.target_capacity_probe import (
                        get_safe_concurrency,
                        get_safe_qps,
                    )

                    _probed_qps = get_safe_qps(self.target)
                    _probed_tasks = get_safe_concurrency(self.target)
                    if _probed_qps is not None and int(_probed_qps) < int(qps):
                        qps = int(_probed_qps)
                        logger.info(f"      📉 容量探测上限生效: QPS → {qps}")
                    if _probed_tasks is not None and int(_probed_tasks) < int(tasks):
                        tasks = int(_probed_tasks)
                        logger.info(f"      📉 容量探测上限生效: 并发任务 → {tasks}")
                except Exception as _pe:  # noqa: BLE001 - T15: Probe exception must not affect pacing
                    logger.debug(f"      ⚠️ 容量探测上限读取失败（忽略）: {_pe}")

            if self._user_initial_qps is not None:
                qps = self._user_initial_qps
            if self._user_max_tasks is not None:
                tasks = self._user_max_tasks

            return qps, tasks

        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt main process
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
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt main process
            logger.warning(f"   ❌ 任务异常: {e}")
            # 2026-11-19：重试要分因。瞬态（超时/限流/供应商 5xx）重试有意义；
            # 引擎自身 bug（TypeError/AttributeError…）重试三次只是把同一行代码再炸三遍，
            # 白烧预算并把「引擎写错了」伪装成「目标不稳」。分类口径复用执行侧既有白名单。
            try:
                from vulnclaw.ai.orchestration.phases.phases_executor import (
                    _looks_like_provider_error,
                )
                _transient = bool(_looks_like_provider_error(e))
                _retry = getattr(self.task_queue, "retry_task", None)
                if task and callable(_retry):
                    await _retry(
                        task.get("task_id", ""),
                        reason=("transient" if _transient else "engine_bug"),
                    )
            except Exception as _re:  # noqa: BLE001 - 归因/重试失败不得影响主流程
                logger.debug(f"[retry] 分类重试失败（忽略）: {_re}")
        finally:
            # Removed task.clear(). Original code cleared tasks on timeout/cancellation,
            # Each empty run times out after 120s, and is discarded after budget burnout (all valid work lost).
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
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt main process
            logger.warning(f"⚠️ 被动爬虫异常: {e}")
        finally:
            try:
                await agent.stop()
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt main process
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
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt main process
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
        except Exception as e:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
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

            # If all candidate tasks fail, fallback to global pool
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
        # (Rule 12: Same semantics ≥2 implementations ⇒ fix only one = false closure). Change here must also change there.
        async with self._model_lock:
            stats = {
                "total_calls": sum(self._model_stats.values()),
                "per_model": dict(self._model_stats),
                "failures": dict(self._model_failures),
            }
        try:
            from vulnclaw.ai.core import TokenBudget

            _totals = TokenBudget.totals_snapshot()
            stats["tokens_per_model"] = _totals
            stats["total_tokens"] = sum(v["total_tokens"] for v in _totals.values())
        except Exception:  # noqa: BLE001 - Missing statistics must not affect scanning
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
        except Exception as e:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
            logger.debug(f"超时模型降级失败: {e}")

    async def _ask_ai(
        self,
        prompt: str,
        system: str = "",
        temperature: float = 0.1,
        max_tokens: int = 2048,
        compress: bool = False,
        use_cache: bool = False,
        task_type: str = "default",
        usage_site: str = "",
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
            # P2-1: Auto-degrade to smaller model after 2 consecutive timeouts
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
        usage_site: str = "",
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
                wrap_data=True,
                retries=2,
                use_cache=use_cache,     # P1-2
                usage_site=usage_site or None,
            )
            await self._record_model_result(model, True)
            return result
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt main process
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
                except Exception as e2:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt main process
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
                        try:
                            await self.balancer.record_result(provider_key, True)
                        except Exception:  # noqa: BLE001 - Accounting must never disrupt
                            logger.debug("balancer 记账失败（忽略）")
                        return result
                    except Exception as e3:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt main process
                        await self._record_model_result(fallback_model_name, False, str(e3))
                        # ⚠️ 2026-10-07 (T2-4): Write back on the failure side as well
                        # Otherwise, 'failure' can never enter cooling statistics (gap in health feedback of T2-1).
                        try:
                            await self.balancer.record_result(provider_key, False)
                        except Exception:  # noqa: BLE001 - Accounting must never disrupt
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
                try:
                    await self.balancer.record_result(provider_key, True)
                except Exception:  # noqa: BLE001 - Accounting must never disrupt
                    logger.debug("balancer 记账失败（忽略）")
                return result
            except Exception as e3:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt main process
                await self._record_model_result(fallback_model_name, False, str(e3))
                # ⚠️ 2026-10-07 (T2-4): Write back on the failure side as well.
                try:
                    await self.balancer.record_result(provider_key, False)
                except Exception:  # noqa: BLE001 - Accounting must never disrupt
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
            # 2026-11-16 Q1 fix: publish the profile request budget to the per-host
            # HTTP gate (core/utils.set_profile_request_budget ->
            # effective_http_budget). Without this wiring a standard-profile scan
            # (budget_requests=20000) starved at the legacy hard-coded 2000 floor:
            # the rest run recorded budget_exhausted:per_host_http_budget=265 +
            # evidence_starved:budget=238 (_runtime_cache/tmp/_r2_rest.log:753-759).
            try:
                from vulnclaw.core.utils import set_profile_request_budget

                set_profile_request_budget(self.scan_budget_requests)
            except Exception:  # noqa: BLE001 - lift failure falls back to legacy default
                pass
            if prof.scan_timeout_s:
                try:
                    from vulnclaw.config.settings import settings
                    _ovr = int(settings.profile_scan_timeout_override or 0)
                    settings.max_scan_time = _ovr if _ovr > 0 else int(prof.scan_timeout_s)
                    # 2026-11-18 实测（testaspnet, 真实扫描）：--profile fast 承诺 300s 墙钟，
                    # 实际跑了 2256s。原因不是引擎慢，而是两层静默覆盖：
                    #   ① PROFILE_SCAN_TIMEOUT_S=7200（env 优先于档位）⇒ 档位的 300s 从未生效；
                    #   ② SCAN_COMPLETENESS_MODE=1 + SCAN_DRAIN_HARD_CAP_S=0 ⇒ 攻击阶段「队列 drain
                    #      到空」没有丢弃式截止。
                    # 用户看日志只看得到「耗时: 2256s」，看不到"档位根本没被采纳" ⇒ 必须明写。
                    if _ovr > int(prof.scan_timeout_s):
                        logger.warning(
                            "⚠️ [档位墙钟] --profile %s 声明 %ss，但 PROFILE_SCAN_TIMEOUT_S=%s 覆盖了它"
                            "（env 优先）⇒ 本轮 max_scan_time=%ss，档位承诺的墙钟不生效。"
                            "要拿到档位墙钟：PROFILE_SCAN_TIMEOUT_S=%s + SCAN_COMPLETENESS_MODE=0",
                            prof.name,
                            int(prof.scan_timeout_s),
                            _ovr,
                            _ovr,
                            int(prof.scan_timeout_s),
                        )
                    # 2026-11-18：档位墙钟 vs 自身阶段预算是否自相矛盾（实测 fast=300s 时
                    # recon(300)+taskgen(60)+scan(380)+收尾(60) ≈ 800s > 300s，攻击段只剩几十秒，
                    # 报告 0 条）。这不是"再快一点"的问题，是承诺与配置互相打架，必须明写。
                    try:
                        _walls = int(settings.max_scan_time or 0)
                        _floors = (
                            float(settings.recon_budget_floor_s or 480)
                            + float(settings.phase_timeout_taskgen_s or 300)
                            + float(settings.phase_timeout_scan_s or 900)
                            + float(settings.phase_timeout_report_s or 900)
                        )
                        if _walls > 0 and _floors > _walls:
                            logger.warning(
                                "⚠️ [档位墙钟] %s 声明 %ss，但自身阶段预算合计约 %.0fs > 墙钟"
                                "（recon %.0f + taskgen %.0f + scan %.0f + report %.0f）"
                                "⇒ 全局硬墙钟会把前置阶段按比例压缩，攻击段只分到约 %ss，"
                                "召回会明显下降。要覆盖请用 standard/deep，或调大 "
                                "PROFILE_SCAN_TIMEOUT_S / 关掉 SCAN_COMPLETENESS_MODE 的取舍。",
                                prof.name, _walls, _floors,
                                float(settings.recon_budget_floor_s or 480),
                                float(settings.phase_timeout_taskgen_s or 300),
                                float(settings.phase_timeout_scan_s or 900),
                                float(settings.phase_timeout_report_s or 900),
                                max(0, int(_walls * max(
                                    0.0,
                                    1.0 - self._recon_wall_share(float(_walls)) - 0.15,
                                ))),
                            )
                    except Exception:  # noqa: BLE001 - 告警失败不得影响档位应用
                        audit_suppressed()
                    if bool(settings.scan_completeness_mode) and int(settings.scan_drain_hard_cap_s or 0) <= 0:
                        logger.info(
                            "ℹ️ [档位墙钟] SCAN_COMPLETENESS_MODE=1 且 SCAN_DRAIN_HARD_CAP_S=0 ⇒ "
                            "攻击阶段按队列 drain 到空收尾，不设丢弃式截止；档位墙钟只约束各阶段预算，"
                            "不强制结束本轮（2026-11-18 fast 档实测 300s→2256s）"
                        )
                except Exception as exc:  # noqa: BLE001 - Timeout override failure does not block
                    logger.debug(f"模式超时应用失败（忽略）: {exc}")
            #
            #   max(RECON_BUDGET_FLOOR_S, DEEP_RECON_TIMEOUT_S + 300)
            # Low gear (low-noise/fast) cannot be reduced ⇒ 'minimum workload end-to-end verification' is impossible.
            #
            # ⚠️ Why **must** compress the inner layer simultaneously: Only compressing the outer floor will create
            # i.e., the accident on 2026-09-21 (see 2026-09-21-inner-outer-timeout-contradiction.md).
            # Inner layer also compressed to 'upper bound - 300', maintaining the invariable of outer layer ≥ inner layer + 300.
            #
            _ceil = None
            try:
                _ceil = prof.effective_recon_ceiling_s()
            except Exception:  # noqa: BLE001 - Failure in upper bound derivation must not disrupt gear application
                _ceil = None
            # Otherwise, there will be a semi-effective situation where 'wall clock' is covered to 120s, but recon still ranks by gear 900s.
            try:
                from vulnclaw.config.settings import settings as _st2
                # ⇒ Instance attributes always exist, inline default value 0 is dead code, both writing methods are completely equivalent at runtime.
                # TestNoNewGetattrSettingsFallback: Literally `getattr` under `extra="ignore"`
                _ovr2 = int(_st2.profile_scan_timeout_override or 0)
                if _ovr2 > 0 and _ceil:
                    # 2026-11-19 实测：PROFILE_SCAN_TIMEOUT_S=1800 + --profile fast（档位 300s）时，
                    # 墙钟被抬到 1800s，但 recon 上界仍被**压回档位的 300s** ⇒ 内层深侦察只有 60s，
                    # 短预算模式把 subdomains/nuclei/ffuf 全跳了。override 是运维显式给的**总墙钟**，
                    # recon 上界必须跟着它走（min 只能"收紧"，不能"放宽"，这里两个方向都要成立）。
                    _ceil = int(_ovr2)
            except Exception:  # noqa: BLE001 - Override read failure does not block
                pass
            if _ceil and _ceil > 0:
                self._recon_budget_ceiling_s = int(_ceil)
                try:
                    from vulnclaw.config.settings import settings as _st
                    # 2026-11-19：内层上界不仅要 ≤ 外层 - 300，还要 ≤ **recon 阶段实际分到的份额**
                    # （_clamp_to_global_wall 给 recon 的是总预算的 40%）。否则 override 抬到 1800 时
                    # 内层会算成 1500，而 recon 阶段只拿到 720s ⇒ 又造出「内层 > 外层」的老矛盾
                    # （见 2026-09-21 inner/outer timeout 事故）。
                    _recon_share = int(float(_ceil) * _recon_wall_share(float(_ceil)))
                    _inner_cap = max(60, min(int(_ceil), _recon_share) - 300)
                    # ⇒ Pydantic instance attributes are always present, inline default 600 is **dead code**
                    # Both writing styles are equivalent at runtime. Test `TestNoNewGetattrSettingsFallback`
                    _old_inner = int(_st.deep_recon_timeout_s or 600)
                    if _old_inner > _inner_cap:
                        _st.deep_recon_timeout_s = _inner_cap
                        logger.info(
                            f"🔻 recon 预算上界 {int(_ceil)}s（来自档位 {prof.name} 墙钟）："
                            f"内层 DEEP_RECON_TIMEOUT_S {_old_inner}s → {_inner_cap}s，"
                            f"外层地板同步收敛（保持 外层 ≥ 内层 + 300）"
                        )
                except Exception as exc2:  # noqa: BLE001 - Tightening failure does not block scanning
                    logger.debug(f"recon 内层收紧失败（忽略，仍用原值）: {exc2}")
            logger.info(
                f"🎯 扫描模式 {prof.name}: 引擎 {len(self.engines)} 个 / payload 深度 "
                f"{prof.default_payload_depth} / 并发 {prof.concurrency} / 请求预算 "
                f"{prof.budget_requests or '不限'}（{prof.description}）"
            )
            return True
        except Exception as exc:  # noqa: BLE001 - Mode is an enhancement, failure maintains full scan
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
            # Must be placed before `burp/browser` branch: those branches hit `return`
            try:
                _roles_loaded = self._load_role_cookie_files(session_mgr)
                if _roles_loaded:
                    logger.info(f"👥 多角色会话已装载 {_roles_loaded} 个（cookies 目录 @role 文件）")
            except Exception:  # noqa: BLE001 - Multi-role loading failure does not block existing single session process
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
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception does not interrupt main process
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
            except Exception:  # noqa: BLE001 - Single bad file skipped, does not affect other roles
                logger.debug(f"[多角色] Cookie 文件解析失败，跳过: {path.name}")
                continue
            if not isinstance(data, dict):
                continue
            cookies = data.get(domain)
            if not isinstance(cookies, dict):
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
            (str(finding.get('evidence', ''))[:80]).strip(),
        )

    # -------------------------------------------------------------------------
    # -------------------------------------------------------------------------
    def _stream_budget(self) -> int:
        """P3-1: 动态批大小预算。

        公式：budget = min(50, 5 + len(pending)//10)；
        再结合 rate_limiter 令牌余量自适应——余量充足(+10) 放大批次，
        余量不足(//2) 收窄，避免高并发时每秒频繁触发 AI 调用。
        """
        try:
            pending_count = len(self._pending_verify)
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception does not interrupt main process
            pending_count = 0
        base = min(50, self._stream_budget_n + pending_count // 10)
        tokens = 50.0
        if self.rate_limiter is not None:
            try:
                tokens = float(self.rate_limiter.available_tokens())
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception does not interrupt main process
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
        if wait_pending:
            # 2026-11-18 实测（r7，1200s 档）：这一行等的是 chain_flush_timeout=900s，
            # 完全不受全局墙钟约束 —— 13:44 就到的墙钟被这段 flush 拖到 13:57 才继续，
            # 整轮超时 13 分钟。收尾 flush 必须用「剩余墙钟」当超时上限。
            _flush_to = float(settings.chain_flush_timeout)
            _wall_ts = float(getattr(self, "_wall_deadline_ts", 0.0) or 0.0)
            if _wall_ts > 0:
                _left_flush = max(0.0, _wall_ts - time.time())
                _flush_to = max(5.0, min(_flush_to, _left_flush))
            try:
                await asyncio.wait_for(self._stream_flush_pending(force_all=True, final_flush=True), timeout=_flush_to)
            except asyncio.TimeoutError:
                logger.warning("⏰ [StreamVerify] 收尾 flush 超时（%.0fs，受全局墙钟约束），强制关闭后台协程", _flush_to)
            except Exception as exc:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
                self._stream_errors += 1
                logger.warning("⚠️ [StreamVerify] 收尾 flush 异常: %s", exc)
        self._stream_stopped = True
        self._stream_event.set()
        task = self._stream_task
        self._stream_task = None
        if task is not None and not task.done():
            task.cancel()
            try:
                await asyncio.wait_for(task, timeout=settings.request_timeout)
            except (asyncio.CancelledError, asyncio.TimeoutError, Exception):  # noqa: BLE001 - T15: Fault-tolerant path, single point exception does not interrupt main process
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
        async with self._pending_verify_lock:
            pending_count = len(self._pending_verify)
            if pending_count >= self._stream_budget():
                self._stream_event.set()
                return
        # Otherwise, set event allows the next round of sleep to be interrupted; but usually timeout will automatically refresh.
        self._stream_event.set()

    async def _stream_verify_loop(self) -> None:
        """后台协程：不断等 (budget 条件 or 3s timeout) 然后刷一批增量。"""
        try:
            while not self._stream_stopped:
                try:
                    await asyncio.wait_for(self._stream_event.wait(), timeout=self._stream_timeout_s)
                except asyncio.TimeoutError:
                    audit_suppressed()
                except asyncio.CancelledError:
                    raise
                except Exception:  # pragma: no cover - Event wait itself should not throw # noqa: BLE001 - T15: Fault-tolerant path, single point exception does not interrupt main process
                    audit_suppressed()
                self._stream_event.clear()
                if self._stream_stopped:
                    break
                try:
                    await self._stream_flush_pending(force_all=False, final_flush=False)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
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
                # R13-① turbo 复扫门：复扫批次只放行带 probe_confirmed 的 finding
                # （AI 降级/超时触发的幂等重扫被挡；probe_confirmed 类仍进重验）。
                # 默认开关为 False ⇒ 非 turbo 档逐位不变。
                if bool(settings.profile_rescan_probe_confirmed_only) \
                        and not bool(v.get("probe_confirmed")):
                    self._stream_touched_keys.add(k)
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
        except Exception as exc:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
            self._stream_errors += 1
            logger.warning("⚠️ [StreamVerify] 批次 #%s 失败: %s", self._stream_batches, exc)

    async def _stream_verify_batch(self, batch: List[Dict]) -> None:
        """对一小批 pending 调用现有 cross-verify 流水线：
        直接复用 _verify_all_findings 入口，保证与收尾阶段完全一致的升级/HTTP/exploit 逻辑。
        为避免和 stop_stream_verify 并发时互相打架，这里再临时用 batch 替换 pending 列表。
        """
        batch_keys = {self._finding_verify_key(v) for v in batch}
        async with self._pending_verify_lock:
            saved_pending = list(self._pending_verify)
            self._pending_verify = list(batch)
            self._stream_touched_keys -= batch_keys
            self._verify_inflight = len(saved_pending)
        _batch_ok = False
        try:
            await self._verify_all_findings()
            _batch_ok = True
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
            raise
        finally:
            async with self._pending_verify_lock:
                # Do not write `touched` - otherwise, the tail stage will be filtered out by `touched` ⇒ Never retest again (silent idling).
                _recheck_needed = any(
                    bool(v.get("_ai_degraded")) or bool(v.get("_verify_failed"))
                    for v in batch
                )
                if _batch_ok and not _recheck_needed:
                    self._stream_touched_keys |= batch_keys
                    self._stream_reset_recheck_counts(batch_keys)
                elif _batch_ok and _recheck_needed:
                    # Otherwise, the same batch will be repeatedly pulled out when LLM is not available for a long time (2026-10-20 R12: Idling for 36 minutes / 817 retries).
                    self._stream_apply_recheck_bound(batch_keys)
                elif not _batch_ok:
                    # R17d(2026-12-23)：批次异常/取消 ⇒ 键不得留在 touched（_stream_flush_pending
                    # 在调用前已 add），必须回流收尾 _verify_all_findings 重验（失败批次不消费）。
                    self._stream_touched_keys -= batch_keys
                # Maintain original pending order (as we won't delete touched, just for future debug completeness).
                # Note: _verify_all_findings does not clear _pending_verify internally, so a simple restore is sufficient here.
                transient_items = list(self._pending_verify)
                merged: List[Dict] = list(saved_pending)
                seen_keys = {self._finding_verify_key(v) for v in merged}
                for v in [*batch, *transient_items]:
                    if self._finding_verify_key(v) not in seen_keys:
                        merged.append(v)
                        seen_keys.add(self._finding_verify_key(v))
                self._pending_verify = merged
                self._verify_inflight = 0


    # -------------------------------------------------------------------------
    # -------------------------------------------------------------------------
    @staticmethod
    def _stream_max_recheck() -> int:
        """单条 finding 允许的重验次数上限（默认 3，<=0 时回落到 3，避免配置写 0 变成"一次都不重验"）。"""
        try:
            _n = int(settings.stream_verify_max_recheck)
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
            _n = 3
        return _n if _n > 0 else 3

    def _stream_reset_recheck_counts(self, keys: Set[tuple]) -> None:
        """批次正常完成（无降级）后清零重验计数。"""
        counts = getattr(self, "_stream_recheck_counts", None)
        if not counts:
            return
        for k in keys:
            counts.pop(k, None)
        _gave_up = getattr(self, "_stream_gave_up_keys", None)
        if _gave_up:
            _gave_up -= keys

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
        _gave_up = getattr(self, "_stream_gave_up_keys", None)
        if _gave_up is not None:
            _gave_up |= set(exhausted)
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

        R17a(2026-12-20)：先跑确定性确认状态机（core/confirmation.py）——
        家族硬证据（time_ab_verified / cmd_output / OOB / cross_identity 等）⇒ confirm，
        AI 反对只记 ai_dissent 不降级；只在确定性层给出 none 时才回退旧 AI 口径。
        真实报告实测：2422 条 finding 的 verdict 全 suspicious/pending_review（零 confirm），
        根因就是 confirm 被系在 ai_verdict=="真实漏洞" 上，而 AI 降级时写「待人工复核」。

        严格低误报优先，规则保持可解释：
        1) 硬实锤（exploited / cross_confirmed / OOB 回调）或确定性硬证据 -> confirm；
        2) 确定性差分证据或 ai_verdict=真实漏洞 且置信中等 -> likely；
        3) 其余（待人工复核 / 已跳过 / 预算已满 / 低优先级 / 非漏洞 / low）-> suspicious。
        """
        try:
            from vulnclaw.core.confirmation import classify as _confirm_classify
            _cf = _confirm_classify(finding)
            finding["confirmation"] = _cf
            # 确定性层已给出明确裁决（hard/differential）时采用，且只允许升级不允许降级
            if _cf["level"] in ("hard", "differential"):
                _rank = {"suspicious": 0, "likely": 1, "confirm": 2}
                _old = str(finding.get("verdict") or "suspicious")
                if _rank[_cf["verdict"]] >= _rank.get(_old, 0):
                    finding["verdict"] = _cf["verdict"]
                    return _cf["verdict"]
        except Exception:  # noqa: BLE001 - 确认层异常不得阻断主链路（fail-open 到旧口径）
            pass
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
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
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
                f = {"engine_hits": 0, "queued_for_verify": 0, "published": 0,
                     "dedup_dropped": 0, "stream_verified": 0, "dropped": {}}
                self._funnel = f
            if kind == "dropped":
                _r = reason or "unknown"
                f["dropped"][_r] = int(f["dropped"].get(_r, 0)) + int(n)
            elif isinstance(f.get(kind), int):
                f[kind] += int(n)
        except Exception:  # noqa: BLE001 - Accounting does not block scanning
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
            # Reason ① Reconciliation criteria (count the entire list at one time, entries will not be counted twice); ② catch-all/gap type
            return e
        except Exception:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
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
        except Exception:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
            audit_suppressed()
        try:
            from vulnclaw.core.danger_guard import compliance_blocks

            for _b in compliance_blocks() or []:
                self._pending_review_add(
                    kind="gap", reason="compliance_blocked",
                    extra={"op": _b.get("op"), "detail": _b.get("detail"),
                           "danger_mode": _b.get("mode"),
                           "note": "合规模式（COMPLIANCE_MODE）拦截；如需真实验证需 COMPLIANCE_MODE=0"},
                )
        except Exception:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
            audit_suppressed()

    def _funnel_summary(self) -> None:
        """漏斗账本落盘 + 一行摘要（报告生成前调用，见 `_apply_final_review_gate` 尾部）。"""
        try:
            import json as _json
            import os as _os

            from vulnclaw.core.coverage import get_coverage_ledger

            self._collect_runtime_review_gaps()

            f = self._funnel if isinstance(getattr(self, "_funnel", None), dict) else {}
            try:
                _snap = get_coverage_ledger(str(getattr(self, "target", "") or "")).snapshot()
                _cov_hits = int((( _snap.get("stats") or {}).get("findings_total")) or 0)
                # Residuals like "Engine hits 11 = 3 stored + 5 timed out + 1 duplicate, 2 left unexplained"
                f["engine_hits"] = max(int(f.get("engine_hits") or 0), _cov_hits)
            except Exception:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
                f.setdefault("engine_hits", 0)
            f["report_findings"] = len(getattr(self, "findings", []) or [])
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
            except Exception:  # noqa: BLE001 - The ledger must not bring down the report output
                pass
            try:
                _scan_task_id = getattr(self, "task_id", None)
                for _rp in (getattr(self, "_pending_review", []) or []):
                    if not isinstance(_rp, dict):
                        continue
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
            except Exception:  # noqa: BLE001 - The ledger must not bring down the report output
                pass
            # After merging, discard entries with different parameters as None (evidence and retention items are kept);
            #   ③ phases_report.py:783 self.findings = _kept（split_core_ineligible）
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
                                        detail={"kind": "finding",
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
                        except Exception:  # noqa: BLE001 - Accounting does not block scanning
                            pass
            except Exception:  # noqa: BLE001 - The ledger must not bring down the main process
                pass
            f["target"] = str(getattr(self, "target", "") or "")
            f["ts"] = time.strftime("%Y-%m-%d %H:%M:%S")
            try:
                _p = FUNNEL_LEDGER_PATH or _os.path.join("_runtime_cache", "metrics", "finding_funnel.jsonl")
                _os.makedirs(_os.path.dirname(_p), exist_ok=True)
                with open(_p, "a", encoding="utf-8") as _w:
                    _w.write(_json.dumps(f, ensure_ascii=False) + "\n")
            except Exception:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
                pass
            _drp = ", ".join(f"{k}={v}" for k, v in sorted((f.get("dropped") or {}).items())) or "无"
            # 2026-11-05: The summary line must also print `stream_verified` / `dedup_dropped`.
            logger.info(
                "🧾 [命中漏斗] 引擎原始命中 %d ｜ 进验证队列 %d ｜ 入库 %d ｜ 报告 %d ｜ "
                "待复核台账 %d ｜ 流式已验 %d ｜ 证据去重 %d ｜ 丢弃: %s",
                f.get("engine_hits", 0), f.get("queued_for_verify", 0),
                f.get("published", 0), f.get("report_findings", 0),
                len(getattr(self, "_pending_review", []) or []),
                f.get("stream_verified", 0), f.get("dedup_dropped", 0), _drp,
            )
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
        except Exception:  # noqa: BLE001 - Ledger does not block report generation
            pass

        try:
            from vulnclaw.core.coverage import confirmation_efficiency, confirmation_funnel_summary
            self._confirmation_funnel = confirmation_funnel_summary()
            self._confirmation_efficiency = confirmation_efficiency()
        except Exception:  # noqa: BLE001 - Instrumentation does not affect report generation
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
                except Exception as exc:  # noqa: BLE001 - Polling exceptions are handled as 'unconfirmed'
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
                    f["oob_pending"] = False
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
        except Exception:  # noqa: BLE001 - Failure to close the loop must not affect report output
            audit_suppressed()
        return out

    def _dedup_key(self, finding: Dict) -> Tuple[str, str, str, str]:
        """`_seen_ut` 去重键的**绑定方法**入口（供 phases/* 里的 `self.` 调用）。

        ⚠️ 存在理由：`phases_executor` 被本模块导入，若在 phases 侧写
        `from vulnclaw.ai.orchestration.orchestrator import finding_dedup_key`
        会形成**模块加载期循环 import**（实测直接 SyntaxError/ImportError）。
        而 phases 的方法都由 `bind_phase_methods` 绑成实例方法
        ⇒ 走 `self._dedup_key(...)` 既零 import 成本，
        又让「唯一真源」仍是模块级的 `finding_dedup_key`。
        """
        return finding_dedup_key(finding)

    def _add_finding(self, finding: Dict, source: str = ""):
        # See docs/records/incidents/2026-09-19-global-scan-batch-swallowed.md —— `_execute_global_scan` is called with `_add_finding(r, engine_name)` with two parameters, but the original signature only had finding ⇒ TypeError is swallowed by the outer `except Exception` as "Global scan *** failed", and the **entire** results of this engine**batch** are not stored (production log evidence: cors / open_redirect / dns_security). Now it is changed to an optional source parameter and filled back according to the caller's original intention, with no change in behavior for single parameter callers.
        if source and isinstance(finding, dict):
            finding.setdefault("source", source)
        self._funnel_bump("engine_hits")
        # 2026-11-19：出处兜底标注。**不做判定**，只回答"这条结论有没有工具背书"：
        # 没有 judged_by 的一律记 builtin:<source|engine>，报告里的 tool/builtin 比例
        # 因此是实测覆盖率（口径见 core/tool_triage.py）。工具路径早已自行标 tool:<name>。
        try:
            from vulnclaw.core.tool_triage import ensure_provenance
            ensure_provenance(finding, source)
        except Exception:  # noqa: BLE001 - 标注失败不得影响落库
            pass
        self._restore_finding_url(finding)
        try:
            from vulnclaw.core.evidence_ref import build_evidence_ref
            finding["evidence_ref"] = build_evidence_ref(
                finding, observed_at=time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime()))
        except Exception:  # noqa: BLE001 - Not being able to calculate the anchor must not affect the storage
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
                                "evidence_ref": finding.get("evidence_ref")})
        except Exception:  # noqa: BLE001 - The ledger must not bring down the main process
            pass
        # ② Old logic is **unconditionally discarded**, even Critical only leaves one line INFO ⇒ strong evidence is retained and printed
        _neg = [x.strip() for x in (settings.negative_endpoints or "").split(",") if x.strip()]
        if _neg and _negative_endpoint_hit(str(finding.get("url", "")), _neg):
            _sev = str(finding.get("severity") or "").strip().lower()
            _strong = bool(finding.get("confirmed")) or _sev in ("critical", "high", "medium")
            if _strong:
                # But no matter which one, it must **be visible**, not silently swallowed.
                finding["negative_endpoint_anomaly"] = True
                logger.warning(f"   ⚠️ [负样本异常] 强证据命中负样本端点：{finding.get('type')} sev={finding.get('severity')} @ {finding.get('url')} ⇒ 保留并标记待复核")
            else:
                logger.info(f"   [负样本] {finding.get('type')} @ {finding.get('url')} 命中负样本端点（弱证据），丢弃")
                try:
                    ledger_emit("dropped", task_id=None, kind="finding",
                                engine=finding.get("engine") or finding.get("source"),
                                target=str(finding.get("url") or ""),
                                param=str(finding.get("parameter") or ""),
                                detail={"kind": "finding",
                                        "reason": "negative_endpoint",
                                        "type": str(finding.get("type") or "")[:80]})
                except Exception:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
                    pass
                try:
                    self._funnel_bump("dropped", 1, "negative_endpoint")
                except Exception:  # noqa: BLE001 - Accounting does not interrupt scanning
                    pass
                return
        try:
            finding["verdict"] = self._classify_finding_verdict(finding)
        except Exception as exc:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
            logger.debug(f"verdict 分级失败，跳过: {exc}")
        # It also floods the report and makes the "pending review ledger" noise. Keep duplicate parameter lists for traceability during merging.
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
                    except Exception:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
                        pass
                    try:
                        ledger_emit("dropped", task_id=None, kind="finding",
                                    engine=finding.get("engine") or finding.get("source"),
                                    target=str(finding.get("url") or ""),
                                    param=str(finding.get("parameter") or ""),
                                    detail={"kind": "finding",
                                            "reason": "dedup_evidence_identical",
                                            "type": str(finding.get("type") or "")[:80]})
                    except Exception:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
                        pass
                    try:
                        self._funnel_bump("dedup_dropped", 1, "evidence_identical")
                    except Exception:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
                        pass
                    return
        key = finding_dedup_key(finding)
        if key in self._finding_keys:
            try:
                ledger_emit("dropped", task_id=None, kind="finding",
                            engine=finding.get("engine") or finding.get("source"),
                            target=str(finding.get("url") or ""),
                            param=str(finding.get("parameter") or ""),
                            detail={"kind": "finding",
                                    "reason": "dedup_key",
                                    "type": str(finding.get("type") or "")[:80]})
            except Exception:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
                pass
            self._funnel_bump("dropped", 1, "dedup_key")
        if key not in self._finding_keys:
            self._finding_keys.add(key)
            try:
                self._enrich_finding(finding)
            except Exception as exc:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
                logger.debug(f"finding 后处理跳过: {exc}")
            self.findings.append(finding)
            for _hook in list(_FINDING_SNAPSHOT_HOOKS):
                try:
                    _hook()
                except Exception:  # noqa: BLE001 - Snapshots do not bring down the main process
                    pass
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
            except Exception:  # noqa: BLE001 - The ledger must not bring down the main process
                pass
            self._funnel_bump("published")

            # ⇒ The key criteria must be **consistent** with the regular deduplication (quadruple tuple), otherwise the front-end filtering is more coarse than the regular strategy.
            self._seen_ut.add(finding_dedup_key(finding))
            # Scan call → getattr guard to prevent AttributeError from piercing the entire global scan line.
            if getattr(self, "_bandit", None) is not None:
                try:
                    self._bandit.record(key_from_finding(finding), hit=True)
                except Exception:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
                    logger.debug("[SP16.1] bandit hit 回注失败，跳过", exc_info=True)
            if getattr(self, "_checkpoint", None) is not None:
                try:
                    self._checkpoint.add_finding(finding)
                except Exception:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
                    audit_suppressed()
            try:
                if str(finding.get('severity', '')).lower() in ('high', 'critical'):
                    _cp = (finding.get('url', ''), finding.get('parameter', ''))
                    self._confirmed_params.add(_cp)
                    self._confirmed_categories.setdefault(_cp, set()).add(
                        vuln_category(finding.get('type', '') or finding.get('engine', ''))
                    )
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process.
                audit_suppressed()
            try:
                get_metrics().inc_vuln(
                    str(finding.get('severity', 'unknown')) or 'unknown',
                    str(finding.get('type', 'unknown')) or 'unknown',
                )
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process.
                audit_suppressed()
            # Plugin event #2 (contract v1, anchor 2): notifying plugin after storage.
            # Dispatch only on actual addition (not hit by duplicate check), avoid duplicate events; pass shallow copy, plugin must not alter main chain object.
            dispatch_plugin_event_sync(
                "on_vuln_found",
                target=str(getattr(self, "target", "") or ""),
                finding=dict(finding),
            )
            # ============================================================
            # ------------------------------------------------------------
            # This method has its own exception guard, any failure does not affect finding storage.
            # ============================================================
            self._trigger_capabilities_for_finding(finding)

            # ============================================================
            # ------------------------------------------------------------
            # ============================================================
            try:
                attach_post_exploit_playbook(finding)
            except Exception as exc:  # noqa: BLE001 - Action card failure does not affect storage.
                logger.debug("   [后渗透行动卡] 生成跳过（异常已忽略）: %s", exc)

    # ------------------------------------------------------------------
    #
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
        except Exception as exc:  # noqa: BLE001 - Trigger failure does not affect finding storage/reporting.
            logger.debug("   [能力触发] 跳过（异常已忽略）: %s", exc)

    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    # _build_repro_url / _request_cookie_header / _build_curl_command / _enrich_finding /

    async def _run_extras_block(self) -> None:
        """SH17.1：extras 阶段主体（与浏览器被动流并行，收尾合并）。

        2026-10-30 hard_lab(8090) 归因：声明线/元规则线挪到社区线（Nuclei）之前——
        实测 scan4 社区线 Nuclei 240s 超时 + 验证器冷却重试把 900s 阶段预算吃光，
        wait_for 中断时声明线尚未开跑 ⇒ 存储XSS/二次注入/DOMXSS/业务逻辑整轮零检出。
        声明线开销极小（32 候选 ≈4s）却承载 4 类 GT 检出，必须最先跑。
        """

        if settings.vulnspec_line_enabled:
            try:
                await self._run_vulnspec_line()
            except Exception:  # noqa: BLE001 - Declaration line exceptions do not interrupt extras
                audit_suppressed()

        # Morpheus invariant property line (ID candidates for read-only, zero side effects) (forwarded before synchronization).
        if settings.metamorphic_line_enabled:
            try:
                await self._run_metamorphic_line()
            except Exception:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
                audit_suppressed()

        if self._enable_idor:
            try:
                await self._scan_idor()
            except Exception:  # noqa: BLE001 - IDOR line exceptions do not interrupt extras and other branches
                audit_suppressed()

        if (
            settings.nuclei_community_line
            or True
        ):
            try:
                await self._run_nuclei_community_line()
            except Exception:  # noqa: BLE001 - Community line exceptions do not interrupt extras
                audit_suppressed()

        if self._enable_default_creds:
            await self._check_default_creds()

        if settings.sequence_chain_enabled:
            try:
                await self._run_sequence_chain_line()
            except Exception:  # noqa: BLE001 - Sequence line exceptions do not interrupt extras
                audit_suppressed()

        # (Community line Nuclei 240s timeout consumes stage budget, declare line will run zero round), no need to repeat here.

        # _run_api_version_scan / _run_smuggling_scan / _run_http2_ws_scan /

        if self._browser_passive_task is not None and not self._browser_passive_task.done():
            try:
                await self._browser_passive_task
            except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process.
                logger.warning(f"⚠️ 浏览器被动爬虫任务异常: {e}")
            finally:
                self._browser_passive_task = None

    # (H group orchestrator split), bound by bind_phase_methods, no class-level copy retained here.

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
        except Exception as _me:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process.
            logger.debug(f"指标落盘失败（不影响扫描）: {_me}")

    def _ai_cost_usd(self) -> float:
        """C1 成本核算：从 LLM 客户端单例的 TokenBudget 取累计成本（美元）。"""
        try:
            from vulnclaw.ai.core import get_llm_client
            client = get_llm_client()
            return round(float(getattr(client.budget, "cost_estimate", 0.0)), 4)
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process.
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
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process.
            return
        if cost > settings.ai_cost_budget_usd:
            degrade_pool = list(settings.ai_cost_degrade_models or [])
            current_pool = self._get_model_pool()
            already_degraded = bool(degrade_pool) and current_pool == [
                m for m in degrade_pool if m in current_pool
            ] and bool(current_pool)
            if degrade_pool and not already_degraded and not self._cost_degrade_applied:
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
                except Exception:  # noqa: BLE001 - [default_val] Set empty table when [indicator] is unreadable, do not interrupt scanning
                    stats = {}
            if not stats:
                return False

            down = {k: v for k, v in stats.items() if not v.get("available", True)}
            if len(down) < len(stats):
                return False
            try:
                cooldown_remaining = max(
                    float(v.get("cooldown_remaining") or 0.0) for v in down.values()
                )
            except Exception:  # noqa: BLE001 - [default_val] Set 0 when remaining cooldown is unreadable
                cooldown_remaining = 0.0
            if cooldown_remaining <= 0.0:
                return False

            try:
                breakers = dict(get_provider_failover().get_status() or {})
            except Exception:  # noqa: BLE001 - [default_val] Set empty when circuit breaker status is unreadable
                breakers = {}
            if breakers and any(str(b.get("state")) == "CLOSED" for b in breakers.values()):
                return False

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
            except Exception:  # noqa: BLE001 - [best_effort] Failure in degrading event marking does not affect the degrading decision itself.
                pass

            # Batch rough judgment returns None (does not consume budget), _ask_ai quick failure to avoid.
            # Other AI calls in verify/report stages wait for full timeout.
            if getattr(self, "rate_limiter", None) is None:
                try:
                    self.rate_limiter = get_rate_limiter(
                        getattr(self, "initial_qps", None) or 3
                    )
                except Exception:  # noqa: BLE001 - [best_effort] Still mark degrading when limiter rebuild fails, do not interrupt.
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
        except Exception as exc:  # noqa: BLE001 - Availability determination exceptions only log debug, maintain original behavior without tripping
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
        except Exception as _e:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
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
        except Exception as _e:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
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
            # P6-2: Recall target historical experience before running (same fingerprint cross-session learning), consolidate this round's achievements.
            await coord.recall_memory()
            # ============================================================
            # ------------------------------------------------------------
            # `_run_phase_timeboxed`'s `asyncio.wait_for` controls budget —— actual timeout for this phase is 900s
            # (⏱️ [SH17.1] Stage timeout: agent_coordinator [budget 900s]), CancelledError from
            #   security_headers 8 / business_logic 6 / info_leak 4 / host_header 2 / idor 1。
            # ============================================================
            try:
                await coord.coordinate()
            finally:
                coord.bridge_into(self)
                logger.info("   🔀 [AgentCoordinator] 阶段收口（含超时/取消）→ 副 agent 发现已并回主链路")
                try:
                    await asyncio.shield(coord.persist_memory())
                except Exception:  # noqa: BLE001 - Memory disk failure does not affect the main chain
                    audit_suppressed()
            self._coord_dispatch_count = int(getattr(coord, "nodes", None) and len(coord.nodes) or 0)
            logger.info(
                f"🌲 [AgentCoordinator] 完成: agents={len(coord.nodes)}, "
                f"snapshot={coord.snapshot.version}, 黑板={coord.snapshot.blackboard.digest()}"
            )
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single point exceptions must not interrupt the main process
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
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point exceptions must not interrupt the main process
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
        except Exception:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
            logger.debug("[S1] danger_guard 不可用，按 deny 处理（降级本地确定性兜底）")
            return False

    # ============================================================
    # Stage order is the execution order of run(), write start before each stage begins and done after it ends
    # ============================================================
    _STAGES = [
        "recon",
        "taskgen",
        "scan",
        "chain_router",
        "react_deep_dive",
        "agent_coordinator",
        "extras",
        "verify",
        "report",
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
            except Exception:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
                audit_suppressed()
        try:
            yield True
        finally:
            if self._checkpoint is not None:
                try:
                    self._checkpoint.save_stage_done(idx, name)
                except Exception:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
                    audit_suppressed()

    async def _run_phase_timeboxed(self, name: str, coro):
        """SH17.1 阶段预算：单阶段 wall-clock 超时只中断本阶段，跳过继续（不整扫报废）。
        预算随阶段工作量自适应（2026-09-06）：findings 驱动阶段∝len(findings)，
        scan∝pending，recon/taskgen∝目标数；未探出规模时回退静态 floor。
        动态值写回 self._phase_budgets[name]，供阶段内部(如 attack 内层)读取保证 内层<外层。"""
        _dyn = self._recompute_phase_budget(name)
        # 2026-11-18 全局硬墙钟：阶段预算只是"给多少"，不是"总共多久"。实测
        # （testfire 轻配方：COMPLETENESS_MODE=0 + PROFILE_SCAN_TIMEOUT_S=300）
        # 各阶段预算相加 = 300(recon)+60+380(scan)+900×N ⇒ 实际跑 1558s，
        # 用户看到的"300s 档位"根本没兑现。这里把每阶段预算再按**全局剩余**夹一次，
        # 并且墙钟到点后除 report/verify 外的阶段直接跳过（留痕，不静默）。
        _dyn = _clamp_budget_to_wall(self, name, _dyn)
        if _dyn and _dyn > 0:
            self._phase_budgets[name] = int(_dyn)
            logger.info(f"   [deadline] {name} 阶段预算(自适应): {self._phase_budgets[name]}s")
        elif float(getattr(self, "_wall_deadline_ts", 0.0) or 0.0) > 0:
            # 2026-12-08（R132 破案）：全局墙钟把预算夹到 0 ⇒ 墙钟判死。init 时
            # 预填的静态 floor（phase_timeout_recon_s=900 等）不能绕过这个判决，
            # 否则阶段照跑（R130 recon 51s 靠此漏洞漏网）而墙钟审计说它该死。
            self._phase_budgets[name] = 0
        budget = self._phase_budgets.get(name, 0)
        if not budget:
            # 两种 0 的语义必须分开（2026-11-18）：
            #   ① 配了全局墙钟且剩余 ≤0 ⇒ **真跳过**（阶段不执行，但要留痕）；
            #   ② 没配墙钟/没配预算 ⇒ 老语义：不设限，直接跑。
            _wall_now = float(getattr(self, "_wall_deadline_ts", 0.0) or 0.0)
            # R17d(2026-12-23)：verify 墙钟到点也不许静默饿死——给 30s 本地分类宽限，
            # 只跑 confirmation.classify（+ 本地规则命中），零 LLM、零网络请求。
            if name == "verify" and _wall_now > 0:
                logger.warning(
                    "   [deadline] verify 阶段墙钟已到（剩余 ≤0s）⇒ 仍给 30s 本地分类宽限"
                    "（只跑 confirmation.classify，不发网络请求）")
                self._phase_budgets[name] = 30
                try:
                    self._verify_local_only = True
                    return await asyncio.wait_for(coro, timeout=30.0)
                except asyncio.TimeoutError:
                    logger.warning("⏱️ [SH17.1] verify 本地分类宽限 30s 超时，跳过继续")
                    return None
                finally:
                    try:
                        self._verify_local_only = False
                    except Exception:  # noqa: BLE001 - 标志复位失败不得影响收尾
                        audit_suppressed()
            if _wall_now > 0:
                logger.warning(
                    "   [deadline] 全局墙钟已到（剩余 ≤0s），跳过阶段: %s", name)
                try:
                    self._pending_review_add(
                        kind="gap", reason="global_wall_clock",
                        extra={"phase": name,
                               "note": "全局墙钟到点，该阶段整体未执行（不是'没漏洞'）"})
                except Exception:  # noqa: BLE001 - 记账失败不得影响收尾
                    audit_suppressed()
                # 2026-11-18：跳过的阶段**不 await**，必须显式 close 掉这个 coroutine，
                # 否则运行期抛 "coroutine ... was never awaited"（r7 实测刷屏），
                # 且协程对象挂到 GC 才回收 —— 长扫里是可观测的资源泄漏。
                try:
                    _close = getattr(coro, "close", None)
                    if callable(_close):
                        _close()
                except Exception:  # noqa: BLE001 - 关闭失败不得影响收尾
                    audit_suppressed()
                return None
            return await coro
        # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
        # Broadcast sentinel closure); cap>0 only retains one optional hard limit for scenarios requiring time-limited execution
        if name == "scan" and getattr(self, "_scan_drain_mode", False):
            _cap = float(settings.scan_drain_hard_cap_s or 0)
            if _cap <= 0:
                # 2026-11-19 实测（testasp，2400s 硬墙 + drain）：recon 960 + scan 938 就把时间吃光，
                # verify 只剩 27.6s ⇒ 3 条真 finding 全部「未背书」进待复核，正文 0 条、召回 0。
                # drain 不是"无限跑"：必须让出收尾留白（_wall_tail_s，verify+report 用）。
                _wall = float(getattr(self, "_wall_deadline_ts", 0.0) or 0.0)
                if _wall > 0:
                    _reserve = float(getattr(self, "_wall_tail_s", 0.0) or 0.0)
                    _left = max(0.0, _wall - time.time())
                    budget = max(1.0, _left - _reserve)
                    self._phase_budgets[name] = int(budget)
                    logger.info(
                        "   [deadline] scan 完整性模式：仍按队列 drain，但必须留出收尾 %.0fs"
                        "（剩余 %.0fs）⇒ 本阶段上限 %.0fs", _reserve, _left, budget)
                else:
                    logger.info("   [deadline] scan 完整性模式：队列 drain 到空，不套阶段墙钟")
                    return await coro
            else:
                # 只有显式配了 SCAN_DRAIN_HARD_CAP_S 才再压一层硬上限（0 时上面的分支已处理）
                budget = min(float(budget), _cap)
                self._phase_budgets[name] = max(1, int(budget))
                logger.info(f"   [deadline] scan 完整性模式 + 硬上限 {budget:.0f}s")
        try:
            return await asyncio.wait_for(coro, timeout=float(budget))
        except asyncio.TimeoutError:
            self._phase_timeouts_hit.append(name)
            logger.warning(f"⏱️ [SH17.1] 阶段超时: {name}（预算 {budget}s），跳过继续")
            # Timeout directly makes the output of security_headers/business_logic/info_leak/host_header/idor disappear.
            # Verify that AI knows "which stages haven't finished", otherwise it will misinterpret "not tested" as "no problem".
            self._pending_review_add(
                kind="gap", reason="phase_timeout",
                extra={"phase": name, "budget_s": int(budget),
                       "note": "该阶段被 wait_for 中断，阶段内产出可能不完整（不是'没漏洞'）"})
            return None

    #: 兼容保留：真实实例上仍可用 `orch._recon_wall_share(x)`；逻辑在模块函数里。
    _recon_wall_share = staticmethod(_recon_wall_share)

    def _clamp_to_global_wall(self, name: str, budget: float) -> float:
        """薄壳：实现见模块级 `_clamp_budget_to_wall`（桩对象也能复用，见其 docstring）。"""
        return _clamp_budget_to_wall(self, name, budget)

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
            # 2026-09-19: The floor has been changed from hard-coded 480 to settings.recon_budget_floor_s (public production)
            # Default value remains unchanged = zero behavior change, production uses .env to mention ≥900.
            _floor_seed = float(settings.recon_budget_floor_s or 480)
            # See docs/records/incidents/2026-09-21-inner-outer-timeout-contradiction.md — Outer budget < Inner ⇒ Deep reconnaissance budget is never fully used, and cuts exactly fall on Burp historical poolin...
            _inner = float(settings.deep_recon_timeout_s or 600)
            _floor_seed = max(_floor_seed, _inner + 300.0)
            #    docs/records/incidents/2026-10-07-recon-floor-inner-timeout-coupling.md）。
            #
            # If scan_timeout_s is given, it means "the upper limit of this round's wall clock is this much" ⇒ recon floor must not exceed it.
            #
            _ceil = getattr(self, "_recon_budget_ceiling_s", None)
            if _ceil and int(_ceil) > 0:
                _floor_seed = min(_floor_seed, float(int(_ceil)))
            _floor = _floor_seed if _targets <= 1 else min(max(240.0 * _targets, _floor_seed), 1920.0)
            return compute_adaptive_budget(_targets, worker=1, rt_ms=200.0, per_task_s=40.0, floor=_floor)
        if name == "taskgen":
            return compute_adaptive_budget(_targets, worker=1, rt_ms=200.0, per_task_s=20.0, floor=60.0)
        _per = {
            "verify": 1.5, "extras": 3.0, "agent_coordinator": 4.0,
            "chain_router": 0.8, "react_deep_dive": 2.0, "report": 0.4, "fallback": 1.0,
        }.get(name, 1.0)
        _floor = float(getattr(settings, f"phase_timeout_{name}_s", 120) or 120)
        _budget = compute_adaptive_budget(_findings, worker=1, per_task_s=_per, floor=_floor)
        if _completeness:
            # These "detection" lines must still be completed even at 0 findings ⇒ at least provide
            _phase_min = float(settings.phase_timeout_min_s or 900)
            _budget = max(_budget, min(_remaining, _phase_min))
        # Minimum integrity (phase_timeout_min_s). Otherwise, react_deep_dive(180s) will always be raised to ≥900s,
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
        except Exception:  # noqa: BLE001 - Timing should never block the main process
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
        funnel = getattr(self, "_react_funnel", None)
        if funnel:
            logger.info("[ASTRA①-2] ReAct 漏斗终值: %s", funnel)
            try:
                import json as _json  # Local imports to avoid expanding module header dependencies
                logger.info("[ASTRA①-2] ReAct 漏斗终值(JSON): %s", _json.dumps(funnel, ensure_ascii=False))
            except Exception:  # noqa: BLE001 - Observational failures must not affect the ledger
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
        try:
            done = self._checkpoint.load_done_tasks()
            if done:
                self._incremental_scanned.update(done)
                self._resume_skip_done = True
                logger.info(f"♻️ [P5-1] 已恢复 {len(done)} 个已扫 (engine,target,param)，主循环将跳过")
        except Exception as _e:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
            logger.debug(f"[P5-1] 恢复已扫三元组失败: {_e}")
        try:
            loaded = self._checkpoint.load_findings()
            for f in loaded:
                # 2026-09-20: Historical checkpoints may contain outdated 'injected URL' versions (cleaning was added later)
                self._restore_finding_url(f)
                key = (
                    f.get('url', ''), f.get('parameter', ''), f.get('type', ''),
                    f.get('method', 'unknown'),
                )
                if key not in self._finding_keys:
                    self._finding_keys.add(key)
                    self.findings.append(f)
                    self._seen_ut.add(finding_dedup_key(f))
            if loaded:
                logger.info(f"♻️ [P5-1] 已恢复 {len(loaded)} 条历史发现并入 findings")
        except Exception as _e:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
            logger.debug(f"[P5-1] 恢复 findings 失败: {_e}")
        try:
            mem = self._checkpoint.load_agent_memory("shared_knowledge")
            if isinstance(mem, dict):
                shared = self._ensure_shared_knowledge()
                shared.setdefault("experiences", [])
                for exp in (mem.get("experiences") or []):
                    shared["experiences"].append(exp)
                logger.info(f"♻️ [P5-1] 已恢复 agent 记忆（经验 {len(mem.get('experiences') or [])} 条）")
        except Exception as _e:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
            logger.debug(f"[P5-1] 恢复 agent 记忆失败: {_e}")

    async def _midwave_cull(self) -> int:
        """Round64: 中途换阵 helper——degraded host + 本轮 WAF defer 记录存在时，

        按引擎批量出队 pending 中降级引擎族（非 P0）任务（AI 复评 + 记账）。
        Round63 定性：deadline enforcer 清队永远抢先吃掉 pending，drain 补跑轮
        的 midwave 块（前提 pending>0）永不进入——换阵设计从未上过战场。
        把换阵提前到 deadline 清队前，被砍任务记 dropped（有账）而非 failed（判败）。
        返回出队数（0=未触发/失败，fail-soft 永不抛）。
        """
        try:
            from vulnclaw.core.waf_sentinel import degraded_hosts as _mw_deg
            _mw_degraded = _mw_deg()
            _mw_deferred = int(getattr(self, "_waf_deferred", 0) or 0)
            if not (_mw_degraded and _mw_deferred > 0):
                return 0
            from vulnclaw.core.engine_plan import build_midwave_plan
            _mw_pend_counts: dict = {}
            try:
                for _pt in getattr(self.task_queue, "_pending_tasks", {}).values():
                    _pe = str((getattr(_pt, "task_data", {}) or {}).get("engine", "") or "")
                    if _pe:
                        _mw_pend_counts[_pe] = _mw_pend_counts.get(_pe, 0) + 1
            except Exception:  # noqa: BLE001 - 分布统计失败 → 空分布（AI 层降级，兜底集仍生效）
                _mw_pend_counts = {}
            _mw_plan = await build_midwave_plan(
                _mw_deferred, _mw_degraded, _mw_pend_counts,
                [getattr(e, "name", "") for e in (self.engines or [])],
            )
            _mw_cull = set(_mw_plan.get("cull") or [])
            _mw_n = 0
            if _mw_cull and hasattr(self.task_queue, "cull_by_engine"):
                _mw_n = await self.task_queue.cull_by_engine(
                    _mw_cull, reason="engine_plan_midwave")
            if _mw_n:
                logger.warning(
                    f"   [EnginePlan] 中途换阵生效（source={_mw_plan.get('source')}）："
                    f"降级 host {set(_mw_degraded.keys())} defer={_mw_deferred} "
                    f"→ 按引擎批量出队 {_mw_n} 个任务"
                )
            return _mw_n
        except Exception as _mw_exc:  # noqa: BLE001 - 换阵失败照常执行（fail-soft）
            logger.debug(f"[EnginePlan] 中途换阵失败（照常）: {_mw_exc}")
            return 0

    async def run(self) -> Dict:
        # Plugin event timing benchmark (contract v1): for use with on_scan_end's elapsed_seconds
        self._plugin_scan_t0 = time.monotonic()
        # 2026-11-18 全局硬墙钟：★ 从 run() 进入即开始计时（含 AI 预热/自动调参/OOB 申请）。
        # 之前每次只按"阶段预算"分配（300+60+380+900×N），所以 --profile fast 承诺 300s
        # 实测跑 1558s，而 completeness 模式更夸张（6025s）。用户看到的档位与真实耗时
        # 长期不一致 ⇒ 这里给整轮一个绝对截止，到点就跳过未跑阶段并保证出报告。
        try:
            _wall_total = float(settings.max_scan_time or 0)
        except Exception:  # noqa: BLE001 - 读到坏值就当"不限"
            _wall_total = 0.0
        self._wall_total_s = _wall_total
        self._wall_shares = _allocate_wall_budget(_wall_total)
        self._wall_deadline_ts = (time.time() + _wall_total) if _wall_total > 0 else 0.0
        # 2026-11-18 实测（900s 档）：收尾只留 90s ⇒ verify 只拿到 60s，10 条 finding
        # 全部「未背书」进待复核、正文 0 条（phase_timings.verify=60.01 是实锤）。
        # 收尾不是"报告要 60s"，而是"验证 + 报告要一段真时间"：按总预算 25% 给尾巴
        # （120~600s），verify 占 60%、report 占 40%。
        _tail_share = (
            float(self._wall_shares.get("verify", 0.0) or 0.0)
            + float(self._wall_shares.get("report", 0.0) or 0.0)
            if self._wall_shares else 0.0)
        self._wall_tail_s = (_wall_total * _tail_share) if _wall_total > 0 else 0.0
        # 2026-12-08（R132 破案）：超短档（<300s）120s 预留吃掉 80% 墙钟，recon 只剩
        # 21s 被 SH17.1 掐死 ⇒ sqli/xss/lfi 全零（R132 实证）。短档按 20% 给尾巴，
        # 下限 30s 保住 report 最小渲染时间。
        if 0 < _wall_total < 300.0:
            self._wall_tail_s = min(120.0, max(30.0, _wall_total * 0.2))
        self._wall_report_reserve_s = self._wall_tail_s
        if self._wall_deadline_ts:
            logger.info(
                "   [deadline] 全局硬墙钟: 总预算 %.0fs，收尾预留 %.0fs"
                "（到点跳过未跑阶段、仍出报告；MAX_SCAN_TIME=0 表示不限）",
                _wall_total, self._wall_report_reserve_s)
        try:
            reset_oob_breaker()
        except Exception:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
            logger.debug("reset_oob_breaker 调用失败（不影响扫描）")
        # 2026-12-09 施工②（R151 dig 报告 P0-2）：本地 OOB 回环启用下沉到编排器。
        # 此前只有 CLI 路径（scan_runner._phase_startup_selfcheck）启用本地回环，
        # 编排器被 MCP/dashboard 等非 CLI 入口直接驱动时盲打引擎永远拿不到回环
        # 通道（ssrf-blind/cmdi-blind 零发现的接线层根因之一）。幂等：CLI 路径
        # 先启用过 → enable_local_oob 再次调用返回同一 base，无副作用。
        try:
            from vulnclaw.core.oob_channel import maybe_enable_local_oob_for_target as _meo
            _meo(str(getattr(self, "target", "") or ""))
        except Exception as _oob_local_exc:  # noqa: BLE001 - T15: 编排容错路径
            logger.debug(f"本地 OOB 回环启用跳过: {_oob_local_exc}")
        # 2026-11-16 production fix: request the OOB collaborator domain once
        # at scan start. _collaborator_domain was only initialized to None and
        # never assigned, so engines (cmdi/ssrf) never got interactsh_domain
        # and verify-side OOB polling was dead (r5: missing_prerequisite=220).
        try:
            from vulnclaw.core.oob_channel import OOBChannel as _OOBChan
            _oob_chan = _OOBChan(provider="auto")
            _oob_dom = await asyncio.wait_for(_oob_chan.request_domain(), timeout=15)
            if _oob_dom:
                self._collaborator_domain = str(_oob_dom)
                logger.info(f"📡 [OOB] Collaborator 域名已就绪: {self._collaborator_domain}")
            else:
                logger.warning("📡 [OOB] 全通道不可用（interactsh/webhook/dnslog）——盲打类引擎将 fail-closed 跳过")
        except Exception as _oob_exc:  # noqa: BLE001 - T15: channel failure degrades to the old None behavior
            logger.debug(f"[OOB] Collaborator 申请失败（降级 None）: {_oob_exc}")
        # Plugin event #1 (contract v1, anchor ①): Notify registered plugins at the start of the scan.
        # Discipline: The payload key must not exceed EVENT_PAYLOAD_V1; all exceptions must be swallowed (plugins are enhancements, never interrupt the scan).
        try:
            await dispatch_plugin_event(
                "on_scan_start",
                target=str(getattr(self, "target", "") or ""),
                profile=str(getattr(self, "scan_profile_name", "") or ""),
                engine_count=len(getattr(self, "engines", []) or []),
                scan_started_at=time.strftime("%Y-%m-%d %H:%M:%S"),
            )
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            audit_suppressed()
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
        except Exception:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
            audit_suppressed()

        self._nuclei_update_task = None
        try:
            from vulnclaw.modules.vuln_scanner.cve_nuclei import update_nuclei_templates

            self._nuclei_update_task = asyncio.create_task(update_nuclei_templates())
        except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.debug(f"Nuclei 模板更新任务未启动: {exc}")
        try:
            auto_qps, auto_tasks = await self._auto_tune()

            try:
                if getattr(self, "_spa_detector", None) is not None:
                    await self._spa_detector.detect(self.target)
            except Exception as _se:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
                logger.debug(f"SPA 检测失败（不影响扫描）: {_se}")

            self.initial_qps = auto_qps
            self.max_tasks = auto_tasks

            self.rate_limiter = get_rate_limiter(self.initial_qps)
            self.batch_processor = BatchProcessor(max_batch_size=settings.ai_batch_size)
            self.local_filter = get_local_filter()
            self._bandit = None
            if settings.rl_bandit_enabled:
                from vulnclaw.ai.orchestration.bandit import ContextualBandit
                self._bandit = ContextualBandit(
                    influence=int(settings.rl_bandit_influence or 2),
                    feed_dir=str(settings.rl_bandit_feed_dir or ""),
                    state_path=str(settings.rl_bandit_state_path or ""),
                )
            self.task_queue = SmartTaskQueue(
                max_size=2000, bandit=self._bandit,
                budget_reserve=(float(settings.queue_budget_requests)
                                if settings.queue_budget_requests else None),
                # Round16：v2 bandit 键 tech 维度供给（惰性，brief 后到也安全）
                # Round54：tech_stack[0] 是字母序最小项（Nginx < PHP），多栈目标时
                # bandit 键 tech 段恒吃服务器名、语言/框架经验永不入键。改为
                # 「语言/框架优先」：跳过服务器映射名取第一个应用栈项，回退首项。
                tech_provider=lambda: (lambda _v: [_v] if _v else [])(
                    next((t for t in (getattr(self, "_recon_brief", {}) or {}).get("tech_stack") or []
                         if str(t) not in _SERVER_TECH_TOKENS),
                        ((getattr(self, "_recon_brief", {}) or {}).get("tech_stack") or [None])[0])),
            )
            self._live_intake = LiveIntake()
            set_live_intake(self._live_intake)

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
            except (asyncio.TimeoutError, Exception):  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                logger.warning("⚠️ ChromaDB 初始化超时，降级到内存模式")
                self.memory = None

            _dual = bool(settings.dual_agent_parallel) and self._coord_enabled("agent_coordinator")
            self._dual_agent_coord_elapsed = 0.0
            if _dual:
                logger.info("   [DualAgent] 已启用双智能体并行：广度 scan 与深度 AgentCoordinator 同时执行")
            _pt = time.monotonic()
            async with self._stage("recon"):
                # ⇒ This section's time completely disappears if it times out/throws an exception, reads as "0 seconds",
                try:
                    await self._run_phase_timeboxed("recon", self._recon())
                finally:
                    self._record_phase_timing("recon", _pt)
            # AI 开局规划（engine_plan，2026-12-06）：recon 情报 → 处方单 → 过滤引擎集。
            # 分层：确定性指纹路由 + ai_three_layer 开启时 LLM 复核 + P0 兜底永不砍。
            # fail-soft：任何失败不过滤（等价现状），绝不阻断 recon→taskgen 主链。
            try:
                from vulnclaw.core.engine_plan import (
                    apply_engine_plan as _apply_engine_plan,
                    build_engine_plan as _build_engine_plan,
                )
                _engine_plan = await _build_engine_plan(
                    getattr(self, "_recon_brief", None) or {},
                    [getattr(e, "name", "") for e in (self.engines or [])],
                    str(getattr(self, "scan_profile_name", "") or ""),
                )
                self._engine_plan = _engine_plan
                _n_dropped = _apply_engine_plan(self, _engine_plan)
                if not _n_dropped:
                    logger.debug("[EnginePlan] 开局规划无裁剪（enable 建议已在集内）")
            except Exception as _ep_exc:  # noqa: BLE001 - 开局规划失败不过滤（等价现状）
                self._engine_plan = {}
                logger.debug(f"[EnginePlan] 开局规划失败（不过滤）: {_ep_exc}")
            _pt = time.monotonic()
            async with self._stage("taskgen"):
                try:
                    await self._run_phase_timeboxed("taskgen", self._generate_tasks())
                finally:
                    self._record_phase_timing("taskgen", _pt)
            await self._feed_live_intake()
            # 2026-11-11 Timeout fix: Integrity mode enabled by default (settings.py:849)
            self._scan_drain_mode = bool(settings.scan_completeness_mode)
            async with self._stage("scan"):
                self._start_stream_verify()
                _pt = time.monotonic()
                if _dual:
                    _t0 = time.monotonic()
                    # Default value of agent_coordinator_enabled is True). Original implementation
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
                # 2026-11-11 Timeout fix: live_intake / federal retest / Burp pool during attack
                if getattr(self, "_scan_drain_mode", False):
                    for _resume in range(2):
                        _left = 0
                        try:
                            _left = int(self.task_queue.pending_count())
                        except Exception:  # noqa: BLE001 - Do not rerun if queue state is unreadable
                            _left = 0
                        if _left <= 0:
                            break
                        # 2026-12-06 中途换阵（midwave）：Round64 抽为 _midwave_cull helper
                        # （deadline enforcer 清队前也调用——Round63 定性：否则清队抢先吃
                        # pending，换阵永不触发）。fail-soft：任何失败照常补跑（等价现状）。
                        _mw_n = await self._midwave_cull()
                        if _mw_n:
                            _left = int(self.task_queue.pending_count())
                            if _left <= 0:
                                continue
                        logger.warning(
                            f"   [deadline] scan drain 回头补跑第 {_resume + 1} 轮: "
                            f"仍有 {_left} 个未执行任务（原先会被直接丢弃/成孤儿）"
                        )
                        await self._run_phase_timeboxed("scan", self._execute_with_limiting())
                self._record_phase_timing("scan", _pt)

            self._maybe_trip_cost_breaker()

            async with self._stage("chain_router") as _ran_chain:
                await self._record_coord_timing("chain_router", _ran_chain,
                    self._run_phase_timeboxed("chain_router", self._run_chain_router()))
                # “Is there a connection at the production entry” is the only important question). Dead branch guard
                await self._run_phase_timeboxed("ai_correlate", self._run_ai_correlate())

            async with self._stage("react_deep_dive") as _ran_react:
                await self._record_coord_timing("react_deep_dive", _ran_react,
                    self._run_phase_timeboxed("react_deep_dive", self._run_react_gated_deep_dive()))

            async with self._stage("agent_coordinator") as _ran_coord:
                if _dual:
                    # Here only supplement timing/account book (_STAGES order consistent with P5-1 checkpoint semantics, not repeated).
                    self._phase_timings['agent_coordinator'] = float(getattr(self, "_dual_agent_coord_elapsed", 0.0))
                    logger.info("   [DualAgent] agent_coordinator 已随 scan 并行执行，本段仅记账不重复跑")
                else:
                    await self._record_coord_timing("agent_coordinator", _ran_coord,
                        self._run_phase_timeboxed("agent_coordinator", self._run_agent_coordinator()))

            async with self._stage("extras"):
                # SH17.1: Budget for extras stage (settings.phase_timeout_extras_s), skip incomplete supplement branches on timeout
                await self._run_phase_timeboxed("extras", self._run_extras_block())

            async with self._stage("verify"):
                # SH17.1: Budget for verify stage (settings.phase_timeout_verify_s), retain original findings on timeout
                # Only change whether to send LLM requests, do not change any finding level/deletion;
                # Maintain original behavior silently when failing to determine.
                self._maybe_trip_ai_unavailable_breaker()
                _verify_t0 = time.monotonic()
                try:
                    await self._run_phase_timeboxed("verify", self._run_verify_block())
                finally:
                    self._record_phase_timing("verify", _verify_t0)

            self._force_gc()
            await self._finalize_nuclei_update()
            await self._persist_scan_memory()
            self._save_incremental_state()
            await self._save_target_profile_a32()
            if self._checkpoint is not None:
                try:
                    self._checkpoint.save_agent_memory("shared_knowledge", self._ensure_shared_knowledge())
                except Exception:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
                    audit_suppressed()
            # Masquerade fields and move them to pending_review. Must be executed before the final draft gate, so the gate can see the final state.
            await self._confirm_oob_pending()
            self._apply_final_review_gate()
            async with self._stage("report"):
                if self._checkpoint is not None:
                    try:
                        for f in self.findings:
                            self._checkpoint.add_finding(f)
                    except Exception:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
                        audit_suppressed()
                _pt = time.monotonic()
                # ⇒ Original implementation only records the account if no exception is thrown, completely disappears on timeout
                try:
                    report = await self._run_phase_timeboxed("report", self._generate_report())
                finally:
                    self._record_phase_timing("report", _pt)
            # SH17.1: Write the actual hit stage timeouts into the report (account book can be checked).
            if isinstance(report, dict):
                report["phase_timeouts"] = list(self._phase_timeouts_hit)
                report["orchestration"] = self.orchestration_ledger()
            self._emit_metrics(report)
            if self._checkpoint is not None:
                try:
                    self._checkpoint.mark_finished()
                except Exception:  # noqa: BLE001 - 编排容错路径，单点失败不得中断主链路
                    audit_suppressed()
            # Plugin event #3 (contract v1, anchor ③): Notify plugins at the end of the scan.
            _cov = None
            try:
                from vulnclaw.core.coverage import get_coverage_ledger as _get_cov

                _cov = _get_cov().coverage_verdict()
            except Exception:  # noqa: BLE001 - If the ledger is unavailable, count as incomplete, never interrupt due to observation failure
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
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                audit_suppressed()
            return report
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            logger.error(f"扫描过程中发生错误: {e}")
            import traceback
            traceback.print_exc()
            await self._finalize_nuclei_update()
            await self._persist_scan_memory()
            self._save_incremental_state()
            await self._save_target_profile_a32()
            try:
                self._emit_metrics()
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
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
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            task.cancel()
        finally:
            self._nuclei_update_task = None

async def run_v100_scan(target: str, session, max_tasks: int = None, initial_qps: int = None, resume: bool = False,
                        profile: str = "", adaptive: bool = False) -> Dict:
    global _ACTIVE_ORCHESTRATOR, _LAST_ORCHESTRATOR
    system = V100Orchestrator(target, session, max_tasks, initial_qps, resume=resume, profile=profile,
                              adaptive=adaptive)
    _ACTIVE_ORCHESTRATOR = system
    try:
        return await system.run()
    finally:
        _ACTIVE_ORCHESTRATOR = None
        _LAST_ORCHESTRATOR = system  # Round111: deregister 前缓存，partial 快照兜底

__all__ = ['V100Orchestrator', 'run_v100_scan']