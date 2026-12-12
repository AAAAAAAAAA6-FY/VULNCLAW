# -*- coding: utf-8 -*-
"""扫描中途 WAF 哨兵（2026-12-06，goal Round2：扫描器闭环熔断第一步）。

背景：recon 的 waf_detected 是**开环**的——开局探一次照跑到底。扫描中途 WAF
开始拦截（或开局没探到、中途策略收紧）时，引擎拿拦截页照常判定：烧光预算 +
产出假干净。与 session_watchdog（2026-11-22）同病同方：

  HTTP 层唯一出口（utils._read_response）挂概率性检测 → per-host 计数 →
  编排层消费：payload 深度降级（taskgen）+ 派发侧日志标注（executor）。

检测分级（复用 base.py::_detect_waf_sync 的两阶段结论，头指纹 > 正文措辞）：
  strong：响应头有 WAF 指纹（边缘设备自注入，最强证据）
  weak  ：正文命中 WAF 措辞（可被任意页面抄写，弱证据，要 2 连才计）
哨兵只**观察**，不中止引擎——与看门狗同口径：编排层决定怎么降级。
"""
import re
import time
from collections import defaultdict, deque
from threading import Lock
from typing import Any, Deque, Dict, Optional
from urllib.parse import urlparse

# 观测窗口：滑动最近 N 个响应 + 时间窗，避免历史高峰永久压制命中率
_WINDOW_SIZE = 20
_WINDOW_TTL_S = 180.0
#: weak（正文措辞）命中占比多少才升级 degraded——弱证据门槛要高
_DEGRADE_RATIO = 0.5
#: strong（头指纹）连续命中多少次直接 degraded
_DEGRADE_STRONG_STREAK = 3
#: 降级状态有效期——超时未再观测到拦截 ⇒ 回 elevated（自动恢复，防过降）
_RECOVER_AFTER_S = 120.0

# strong：响应头指纹（与 phases_recon._WAF_HEADER_FINGERPRINTS 同源、面更宽，
# 键名小写匹配头文本整体）
_STRONG_HEADER_FINGERPRINTS = (
    "cf-ray", "__cf_bm", "cf-cache-status", "cf_clearance",
    "x-sucuri-id", "x-iinfo", "x-akamai-transformed",
    "x-amzn-requestid", "x-cnection", "x-f5-client-ip",
    "x-barracuda", "x-fortinet", "x-pan", "x-radware",
    "x-citrix", "x-ddos-guard", "x-stackpath", "x-msedge-ref",
    "x-aliyun", "x-tencent", "x-amz-cf-id",
)
_STRONG_SERVER_HINTS = ("cloudflare", "sucuri", "imperva", "akamai")

# weak：正文拦截措辞（复刻 base.py::_is_waf_block_page 的语义，收紧到高置信项
# —— access denied/blocked/captcha 类；宽泛的 error/security 不算，误报太重）
_WEAK_BLOCK_PATTERNS = (
    re.compile(r"access denied", re.I),
    re.compile(r"request blocked", re.I),
    re.compile(r"blocked by", re.I),
    re.compile(r"captcha", re.I),
    re.compile(r"challenge", re.I),
    re.compile(r"attention required", re.I),
    re.compile(r"one more step", re.I),
    re.compile(r".web server is blocking", re.I),
    re.compile(r"cloudflare ray id", re.I),
    re.compile(r"incapsula", re.I),
    re.compile(r"wordfence", re.I),
)

# 观察对象只限攻击响应（403/429 是强信号，200 大页面正常）
_INTEREST_STATUS = (403, 406, 418, 429, 501)


def _host_of(url: str) -> str:
    try:
        p = urlparse(str(url or ""))
        return (p.hostname or "").lower()
    except Exception:
        return ""


def classify_block_evidence(status: int, headers: Any, text: str) -> str:
    """单响应证据分级：strong / weak / none（纯函数，供 HTTP 层与测试复用）。"""
    try:
        st = int(status or 0)
    except (TypeError, ValueError):
        return "none"
    hdr_text = ""
    try:
        hdr_text = str(dict(headers or {})).lower()
    except Exception:
        hdr_text = ""
    if hdr_text:
        if any(k in hdr_text for k in _STRONG_HEADER_FINGERPRINTS):
            return "strong"
        srv = str((headers or {}).get("server") or "").lower() if hasattr(headers, "get") else ""
        if any(h in srv for h in _STRONG_SERVER_HINTS):
            return "strong"
    body = str(text or "")[:8192]
    if st in _INTEREST_STATUS and any(p.search(body) for p in _WEAK_BLOCK_PATTERNS):
        return "weak"
    # 429 限流本身就是边缘压制信号（无需正文措辞）
    if st == 429:
        return "weak"
    return "none"


class _HostState:
    __slots__ = ("hits", "streak", "degraded_at")

    def __init__(self) -> None:
        # deque[(ts, "strong"|"weak")]
        self.hits: Deque = deque()
        self.streak = 0
        self.degraded_at: Optional[float] = None


_OBS: Dict[str, _HostState] = defaultdict(_HostState)
_LOCK = Lock()

def _cfg(name: str, default):
    """读 settings.waf_sentinel_*（守卫要求真实消费点）；失败回退内置默认。"""
    try:
        from vulnclaw.core.settings import settings
        return getattr(settings, name, default)
    except Exception:
        return default


def _prune(state: _HostState, now: float) -> None:
    ttl = float(_cfg("waf_sentinel_ttl_s", _WINDOW_TTL_S))
    win = int(_cfg("waf_sentinel_window", _WINDOW_SIZE))
    while state.hits and now - state.hits[0][0] > ttl:
        state.hits.popleft()
    if len(state.hits) > win:
        for _ in range(len(state.hits) - win):
            state.hits.popleft()


def note_response(url: str, status: int, headers: Any, text: str) -> Optional[Dict[str, Any]]:
    """HTTP 层出口调用：记录拦截证据；host 触达降级条件 ⇒ 返回降级事件（否则 None）。

    返回事件 {"event": "waf_degraded", "host", "ratio", "streak"}。
    任何异常都不应由此函数抛出（调用方 try/except 兜底）。
    """
    if not _cfg("waf_sentinel_enabled", True):
        return None
    host = _host_of(url)
    if not host:
        return None
    ev = classify_block_evidence(status, headers, text)
    now = time.time()
    with _LOCK:
        state = _OBS[host]
        if ev == "none":
            state.streak = 0
            _prune(state, now)
            # 已降级 + 冷却期内未见新拦截 ⇒ 自动恢复（回 elevated）
            if state.degraded_at is not None and now - state.degraded_at > _RECOVER_AFTER_S:
                state.degraded_at = None
            return None
        state.hits.append((now, ev))
        if ev == "strong":
            state.streak += 1
        else:
            state.streak = 0
        _prune(state, now)
        block_n = sum(1 for _t, k in state.hits if k in ("strong", "weak"))
        ratio = block_n / len(state.hits) if state.hits else 0.0
        degrade = (
            state.streak >= _DEGRADE_STRONG_STREAK
            or (len(state.hits) >= 4 and ratio >= _DEGRADE_RATIO)
        )
        if degrade:
            first = state.degraded_at is None
            state.degraded_at = now
            if first:
                return {
                    "event": "waf_degraded",
                    "host": host,
                    "ratio": round(ratio, 2),
                    "streak": state.streak,
                }
    return None


def host_status(host: str) -> Dict[str, Any]:
    """编排层/调度层读取：该 host 当前 {"state": ok|elevated|degraded, "ratio", "hits"}。"""
    host = str(host or "").lower()
    with _LOCK:
        state = _OBS.get(host)
        if state is None:
            return {"state": "ok", "ratio": 0.0, "hits": 0}
        now = time.time()
        _prune(state, now)
        if state.degraded_at is not None and now - state.degraded_at > _RECOVER_AFTER_S:
            state.degraded_at = None
        # 2026-12-06 Round5：口径与 degraded_hosts 对齐——block 证据 = strong + weak
        # （weak-only 降级场景下旧口径 ratio 恒 0，下游按 ratio 阈值消费会漏判）
        ratio = (
            sum(1 for _t, k in state.hits if k in ("strong", "weak")) / len(state.hits)
            if state.hits else 0.0
        )
        if state.degraded_at is not None:
            stt = "degraded"
        elif len(state.hits) >= 2 and ratio > 0:
            stt = "elevated"
        else:
            stt = "ok"
        return {"state": stt, "ratio": round(ratio, 2), "hits": len(state.hits)}


def degraded_hosts() -> Dict[str, Dict[str, Any]]:
    """编排层读取：当前处于 degraded 的 host 及证据摘要。"""
    out: Dict[str, Dict[str, Any]] = {}
    with _LOCK:
        now = time.time()
        for h, state in list(_OBS.items()):
            if state.degraded_at is not None and now - state.degraded_at > _RECOVER_AFTER_S:
                state.degraded_at = None
            if state.degraded_at is not None:
                _prune(state, now)
                _bn = sum(1 for _t, k in state.hits if k in ("strong", "weak"))
                ratio = _bn / len(state.hits) if state.hits else 0.0
                out[h] = {"state": "degraded", "ratio": round(ratio, 2), "hits": len(state.hits)}
    return out


def reset() -> None:
    """每轮扫描开始清零（与 session_watchdog 同口径，跨轮复用会误判）。"""
    with _LOCK:
        _OBS.clear()

def soft_reset() -> None:
    """轮边界软复位（2026-12-07 Round67）：只清去重集合，保留滑动窗口与 degraded 态。

    WAF 拦截是主机持续属性——跨轮不会消失。硬 reset 会在轮边界制造「失忆窗口」：
    上一轮刚降级的主机，下一轮回注失败样本时哨兵已是 ok 态，WAF 拦截样本
    污染 bandit 学习回路（拦截≠引擎无用）。degraded 态保留到 _RECOVER_AFTER_S
    自然恢复或窗口内干净证据占比回降。
    """
    with _LOCK:
        for _hs in _OBS.values():
            _hs.streak = 0
