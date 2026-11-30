# -*- coding: utf-8 -*-
"""会话过期看门狗（2026-11-22，backlog 首位落地）。

背景：扫描中途 cookie 过期后，引擎拿到登录页照常判定——后半程全部无效还报一堆"疑似"。
最小方案：HTTP 层（_read_response 出口）检测 401/403 + 登录页特征，命中即记 per-host 事件；
编排层消费该事件：停该 host 的新任务 + 报告标注"N 个参数在会话过期后未测"。
检测是**概率性证据**（401 不必然是会话过期），所以只标记不中止整个扫描——由编排层决定。
"""
import time
from collections import defaultdict
from threading import Lock
from typing import Any, Dict, Optional

from urllib.parse import urlparse

_EVENTS: Dict[str, Dict[str, Any]] = {}
_LOCK = Lock()

#: 登录页特征（小写匹配响应体前 4KB）——特征齐两个以上才算过期证据
_LOGIN_MARKERS = (
    "name=\"password\"",
    "name=\"passwd\"",
    "type=\"password\"",
    "sign in",
    "sign-in",
    "log in to",
    "please login",
    "please log in",
    "登录",
    "请登录",
    "用户名或密码",
    "auth/login",
    "/login?",
)

#: 单 host 连续命中多少次才算"会话过期"（1 次可能是权限页，2+ 次连续 = 状态可疑）
_TRIGGER_THRESHOLD = 2


def _host_of(url: str) -> str:
    try:
        p = urlparse(str(url or ""))
        return (p.hostname or "").lower()
    except Exception:
        return ""


def looks_like_session_expired(status: int, text: str, url: str = "") -> bool:
    """401/403 或登录页特征齐备 ⇒ 可疑（概率性证据，不是断言）。"""
    try:
        st = int(status or 0)
    except (TypeError, ValueError):
        return False
    body = str(text or "")[:4096].lower()
    if st in (401, 403):
        # 401/403 + 任一登录特征 = 强证据；纯 403 可能只是权限不足
        hits = sum(1 for m in _LOGIN_MARKERS if m in body)
        return hits >= 1
    if st in (301, 302, 303, 307):
        # 重定向到含 login 的路径 = 中证据（响应体是空壳）
        return any(m in body for m in ("/login", "signin", "auth"))
    if st == 200:
        # 200 但整页就是登录表单（cookie 过期常见表现）
        hits = sum(1 for m in _LOGIN_MARKERS if m in body)
        return hits >= 2
    return False


def note_response(url: str, status: int, text: str) -> Optional[Dict[str, Any]]:
    """HTTP 层出口调用：记录可疑响应；host 达阈值 ⇒ 返回过期事件（否则 None）。"""
    host = _host_of(url)
    if not host:
        return None
    suspicious = looks_like_session_expired(status, text, url)
    with _LOCK:
        st = _EVENTS.setdefault(host, {"suspicious": 0, "total": 0, "first": None, "last": None})
        st["total"] += 1
        if suspicious:
            st["suspicious"] += 1
            st["last"] = time.time()
            st.setdefault("last_url", str(url)[:300])
            if st["first"] is None:
                st["first"] = time.time()
        if st["suspicious"] >= _TRIGGER_THRESHOLD:
            ev = dict(st)
            ev["host"] = host
            ev["event"] = "session_expired"
            return ev
    return None


def expired_hosts() -> Dict[str, Dict[str, Any]]:
    """编排层读取：哪些 host 已判定会话过期（>= 阈值）。"""
    with _LOCK:
        return {h: dict(v) for h, v in _EVENTS.items() if v.get("suspicious", 0) >= _TRIGGER_THRESHOLD}


def reset() -> None:
    """每轮扫描开始清零（同 sqli_tool_budget 口径）。"""
    with _LOCK:
        _EVENTS.clear()