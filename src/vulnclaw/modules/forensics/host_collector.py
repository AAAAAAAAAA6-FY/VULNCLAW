# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
"""主机侧取证**只读**采集器（P0-2）。

只采集、不分析：把 Windows 事件日志与 Linux 认证日志整理成**统一时间线 JSON**，
与 scan session ID 关联，并可经 `timeline_to_playbooks` / `ir_from_timeline`
交给 `engines.playbook_ir` 的 IR 桥消费。

三条红线（每条都有守卫测试）
---------------------------
1. **只读**：`wevtutil` 只允许查询类子命令（`qe`/`gl`/`el`/`ql`/`gli`），
   遇到 `cl`(clear-log) / `sl` / `im` / `ep`(导出到文件) / `um` **直接拒绝**
   —— 取证采集绝不能改变被采集机器的状态。命令行也不带 `/c:` 之类参数。
2. **不直连 subprocess**：一律走 `run_tool`（治理网只挂在它上面；直连会撞
   `test_direct_subprocess_calls_do_not_grow`，src 档基线 40 **无余量**）。
3. **无权限 / 文件缺失 ⇒ SKIPPED + 明确原因**，不崩、**不伪造数据**
   （伪造的时间线比没有时间线更危险，会让人误判"已经查过了"）。

已知边界（如实写清，避免自我宣称超过实际）
------------------------------------------
- Windows `Security` 日志**需要管理员权限**，普通权限下必然 SKIPPED；
- `parse_wtmp` 按 Linux x86_64 glibc 的 `struct utmp`（384 字节/条）解析，
  **本机是 Windows、无法用真实 wtmp 验证**，仅以合成样本覆盖；
- 时间线 → IR 只映射**带 URL 的事件**：主机内部事件（登录/提权/建用户）
  没有"端点"概念，强行建模会伪造出并不存在的 endpoint（宁缺毋滥）。
"""
from __future__ import annotations

import csv
import io
import os
import re
import struct
import sys
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from xml.etree import ElementTree as ET

from vulnclaw.core.logger import logger

__all__ = [
    "DEFAULT_LINUX_LOG_PATHS",
    "MAX_EVENTS",
    "TIMELINE_VERSION",
    "WIN_SECURITY_EVENT_IDS",
    "WEVTUTIL_MUTATING_SUBCOMMANDS",
    "WEVTUTIL_READONLY_SUBCOMMANDS",
    "build_wevtutil_args",
    "collect_host_timeline",
    "ir_from_timeline",
    "parse_linux_auth_text",
    "parse_windows_events_xml",
    "parse_wtmp",
    "timeline_to_playbooks",
]

TIMELINE_VERSION = "host-timeline-1"

# Key EventID: Login success / Login failure / Privilege allocation / User creation.
WIN_SECURITY_EVENT_IDS: Tuple[int, ...] = (4624, 4625, 4672, 4720)

_EVENT_KINDS: Dict[int, str] = {
    4624: "logon_success",
    4625: "logon_failure",
    4672: "privilege_assigned",
    4720: "user_created",
}

WEVTUTIL_READONLY_SUBCOMMANDS: Tuple[str, ...] = ("qe", "gl", "el", "ql", "gli")
# Explicitly forbidden **change/commit** subcommands (clearing logs or exporting files will change the scene).
WEVTUTIL_MUTATING_SUBCOMMANDS: Tuple[str, ...] = ("cl", "sl", "im", "ep", "um")

DEFAULT_LINUX_LOG_PATHS: Tuple[str, ...] = ("/var/log/auth.log", "/var/log/secure")
DEFAULT_WTMP_PATHS: Tuple[str, ...] = ("/var/log/wtmp", "/var/run/utmp")

MAX_EVENTS = 200
_WEVTUTIL_TIMEOUT_S = 60
_MAX_LOG_BYTES = 8 * 1024 * 1024

_URL_RE = re.compile(r"https?://[^\s\"'<>()\[\]]+", re.IGNORECASE)


# ============================================================
# ============================================================
def _localname(tag: Any) -> str:
    """`{ns}Event` → `Event`（wevtutil 输出带默认命名空间，必须按本地名匹配）。"""
    return str(tag).rsplit("}", 1)[-1]


def _text(node: Any) -> str:
    return (getattr(node, "text", None) or "").strip()


def _entry(
    *,
    session_id: str,
    source: str,
    kind: str,
    time_value: str = "",
    event_id: Optional[int] = None,
    actor: str = "",
    detail: str = "",
    extra: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """时间线条目（字段固定，便于下游消费）。"""
    url = ""
    m = _URL_RE.search(detail or "")
    if m:
        url = m.group(0)
    return {
        "scan_session_id": session_id,
        "source": source,
        "kind": kind,
        "time": time_value,
        "event_id": event_id,
        "actor": actor,
        "detail": detail,
        "url": url,
        "extra": dict(extra or {}),
    }


def _timeline(
    *,
    session_id: str,
    platform: str,
    status: str,
    events: Sequence[Dict[str, Any]],
    reason: str = "",
) -> Dict[str, Any]:
    return {
        "version": TIMELINE_VERSION,
        "scan_session_id": session_id,
        "platform": platform,
        "status": status,          # OK / SKIPPED
        "reason": reason,          # Must provide a human-readable reason when SKIPPED.
        "counts": {"events": len(events)},
        "events": list(events),
    }


# ============================================================
# ============================================================
def guard_readonly_args(args: Sequence[str]) -> None:
    """**只读闸门**：校验一条 `wevtutil` 命令行没有变更/落盘语义。

    这是"执行前"的最后一道闸（不只是断言构造函数的输出）：将来若有人改了
    `build_wevtutil_args` 或绕开它直接拼参数，这里仍然会拒绝。

    Raises:
        ValueError: 子命令不在只读白名单内、出现变更子命令、或带 `/c:` 参数。
    """
    items = [str(a) for a in (args or [])]
    if not items:
        raise ValueError("wevtutil 命令行为空")
    sub = items[0].strip().lower()
    if sub in WEVTUTIL_MUTATING_SUBCOMMANDS:
        raise ValueError(f"wevtutil 子命令 {sub!r} 会变更/落盘现场，取证采集拒绝执行")
    if sub not in WEVTUTIL_READONLY_SUBCOMMANDS:
        raise ValueError(f"wevtutil 子命令 {sub!r} 不在只读白名单内，拒绝执行")
    for item in items:
        low = item.strip().lower()
        if low == "clear-log" or low.startswith("/c:"):
            raise ValueError(f"wevtutil 参数 {item!r} 不属于只读语义，拒绝执行")


def build_wevtutil_args(
    log_name: str = "Security",
    event_ids: Iterable[int] = WIN_SECURITY_EVENT_IDS,
) -> List[str]:
    """构造 `wevtutil` 的**只读**查询参数。

    刻意**不带** `/c:`（条数参数）—— 上限由调用方截断，命令行里只出现查询语义，
    这样"只读"这件事可以靠"命令行里有哪些子命令/参数"机械断言（见守卫测试）。
    """
    ids = " or ".join(f"EventID={int(e)}" for e in event_ids)
    args = ["qe", str(log_name), f"/q:*[System[({ids})]]", "/f:xml", "/rd:true"]
    guard_readonly_args(args)
    return args


def parse_windows_events_xml(
    xml_text: str,
    *,
    session_id: str = "",
    limit: int = MAX_EVENTS,
) -> List[Dict[str, Any]]:
    """解析 wevtutil `/f:xml` 输出 → 时间线条目。

    坏数据（空串、非 XML、**半截 XML**）一律记日志并返回已解析部分/空表，**不抛**。
    """
    if not (xml_text or "").strip():
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        logger.warning(f"[取证] Windows 事件 XML 解析失败（数据可能被截断）: {exc}")
        return []

    out: List[Dict[str, Any]] = []
    for node in root.iter():
        if _localname(node.tag) != "Event":
            continue
        event_id: Optional[int] = None
        time_value = ""
        record_id = ""
        data: Dict[str, str] = {}
        for child in node.iter():
            name = _localname(child.tag)
            if name == "EventID" and event_id is None:
                try:
                    event_id = int(_text(child))
                except (TypeError, ValueError):
                    event_id = None
            elif name == "TimeCreated" and not time_value:
                time_value = str(child.attrib.get("SystemTime") or "")
            elif name == "EventRecordID" and not record_id:
                record_id = _text(child)
            elif name == "Data":
                key = str(child.attrib.get("Name") or "")
                if key:
                    data[key] = _text(child)
        if event_id is None:
            continue
        actor = (
            data.get("TargetUserName")
            or data.get("SubjectUserName")
            or data.get("User")
            or ""
        )
        detail = "; ".join(f"{k}={v}" for k, v in sorted(data.items()) if v)
        out.append(_entry(
            session_id=session_id,
            source="windows_security",
            kind=_EVENT_KINDS.get(event_id, "other"),
            time_value=time_value,
            event_id=event_id,
            actor=actor,
            detail=detail,
            extra={"record_id": record_id} if record_id else None,
        ))
        if len(out) >= max(1, int(limit)):
            break
    return out


# ============================================================
# ============================================================
_LINUX_PATTERNS: Tuple[Tuple[re.Pattern, str], ...] = (
    (
        re.compile(
            r"^(?P<t>\w{3}\s+\d+\s\d{2}:\d{2}:\d{2}).*?"
            r"Failed password for (?:invalid user )?(?P<u>\S+) from (?P<ip>[\d.]+)"
        ),
        "logon_failure",
    ),
    (
        re.compile(
            r"^(?P<t>\w{3}\s+\d+\s\d{2}:\d{2}:\d{2}).*?"
            r"Accepted (?:password|publickey) for (?P<u>\S+) from (?P<ip>[\d.]+)"
        ),
        "logon_success",
    ),
    (
        re.compile(
            r"^(?P<t>\w{3}\s+\d+\s\d{2}:\d{2}:\d{2}).*?sudo:\s+(?P<u>\S+)\s*:.*?COMMAND=(?P<c>.*)$"
        ),
        "privilege_use",
    ),
    (
        re.compile(
            r"^(?P<t>\w{3}\s+\d+\s\d{2}:\d{2}:\d{2}).*?useradd.*?new user: name=(?P<u>[^,\s]+)"
        ),
        "user_created",
    ),
)


def parse_linux_auth_text(
    text: str,
    *,
    source: str = "linux_auth",
    session_id: str = "",
    limit: int = MAX_EVENTS,
) -> List[Dict[str, Any]]:
    """解析 `auth.log` / `secure` 文本 → 时间线条目（无法识别的行跳过，不抛）。"""
    out: List[Dict[str, Any]] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        for pattern, kind in _LINUX_PATTERNS:
            m = pattern.search(line)
            if not m:
                continue
            groups = m.groupdict()
            out.append(_entry(
                session_id=session_id,
                source=source,
                kind=kind,
                time_value=str(groups.get("t") or ""),
                actor=str(groups.get("u") or ""),
                detail=line[:500],
                extra={"ip": str(groups.get("ip") or "")} if groups.get("ip") else None,
            ))
            break
        if len(out) >= max(1, int(limit)):
            break
    return out


_UTMP_SIZE = 384
_UTMP_TYPE_OFF = 0
_UTMP_USER_OFF = 44
_UTMP_HOST_OFF = 76
_UTMP_TV_OFF = 340
_UTMP_USER_PROCESS = 7


def parse_wtmp(
    blob: bytes,
    *,
    session_id: str = "",
    limit: int = MAX_EVENTS,
) -> List[Dict[str, Any]]:
    """解析 `wtmp`/`utmp` 记录 → 时间线条目（坏数据跳过，不抛）。

    ⚠️ 按 x86_64 glibc 布局解析；长度不是 384 整数倍时只解析完整记录。
    """
    data = blob or b""
    if len(data) < _UTMP_SIZE:
        return []
    out: List[Dict[str, Any]] = []
    for off in range(0, len(data) - _UTMP_SIZE + 1, _UTMP_SIZE):
        rec = data[off:off + _UTMP_SIZE]
        try:
            (ut_type,) = struct.unpack_from("<h", rec, _UTMP_TYPE_OFF)
        except struct.error:  # pragma: no cover - Length has been verified, defensive retention.
            break
        if ut_type != _UTMP_USER_PROCESS:
            continue
        user = rec[_UTMP_USER_OFF:_UTMP_USER_OFF + 32].split(b"\x00", 1)[0]
        host = rec[_UTMP_HOST_OFF:_UTMP_HOST_OFF + 256].split(b"\x00", 1)[0]
        try:
            (tv_sec,) = struct.unpack_from("<i", rec, _UTMP_TV_OFF)
        except struct.error:  # pragma: no cover
            tv_sec = 0
        out.append(_entry(
            session_id=session_id,
            source="wtmp",
            kind="session_open",
            time_value=str(tv_sec) if tv_sec else "",
            actor=user.decode("utf-8", "replace"),
            detail=f"host={host.decode('utf-8', 'replace')}",
        ))
        if len(out) >= max(1, int(limit)):
            break
    return out


# ============================================================
# ============================================================
def _read_text_bounded(path: str) -> Optional[str]:
    """读取日志文本（有界）。不存在 / 不可读 / 超限 ⇒ None（调用方记 SKIPPED）。"""
    try:
        if not os.path.isfile(path):
            return None
        with open(path, "rb") as fh:
            blob = fh.read(_MAX_LOG_BYTES + 1)
        if len(blob) > _MAX_LOG_BYTES:
            blob = blob[:_MAX_LOG_BYTES]
            logger.warning(f"[取证] {path} 超过 {_MAX_LOG_BYTES} 字节，只取前段")
        return blob.decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001 - Unreadable is SKIPPED, not a crash
        logger.warning(f"[取证] 读取 {path} 失败: {exc}")
        return None


async def _collect_windows(*, session_id: str, limit: int) -> Dict[str, Any]:
    from vulnclaw.core.tool_registry import run_tool, tool_available

    if not tool_available("wevtutil"):
        reason = "wevtutil 不可用（仅在 Windows 上存在）"
        logger.warning(f"[取证] Windows 事件采集 SKIPPED: {reason}")
        return _timeline(
            session_id=session_id, platform="windows", status="SKIPPED", events=[],
            reason=reason,
        )

    args = build_wevtutil_args()
    try:
        result = await run_tool("wevtutil", args=args, timeout=_WEVTUTIL_TIMEOUT_S)
    except Exception as exc:  # noqa: BLE001 - Do not interrupt scanning if collection fails.
        return _timeline(
            session_id=session_id, platform="windows", status="SKIPPED", events=[],
            reason=f"wevtutil 调用异常: {exc}",
        )

    stdout = str(result.get("stdout") or "")
    stderr = str(result.get("stderr") or "")
    if not result.get("success") or not stdout.strip():
        blob = f"{stdout}\n{stderr}".lower()
        if "access is denied" in blob or "拒绝访问" in blob or "权限" in blob:
            reason = "需要管理员权限读取 Security 日志（当前权限不足）"
        else:
            reason = f"wevtutil 未返回事件（returncode={result.get('returncode')}）"
        logger.warning(f"[取证] Windows 事件采集 SKIPPED: {reason}")
        return _timeline(
            session_id=session_id, platform="windows", status="SKIPPED", events=[],
            reason=reason,
        )

    events = parse_windows_events_xml(stdout, session_id=session_id, limit=limit)
    if not events:
        return _timeline(
            session_id=session_id, platform="windows", status="SKIPPED", events=[],
            reason="wevtutil 输出中没有可解析的事件（可能被过滤规则清空）",
        )
    logger.info(f"[取证] Windows 事件采集完成：{len(events)} 条时间线条目")
    return _timeline(
        session_id=session_id, platform="windows", status="OK", events=events,
    )


def _collect_linux(
    *,
    session_id: str,
    limit: int,
    log_paths: Optional[Sequence[str]] = None,
    wtmp_paths: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    paths = list(log_paths) if log_paths is not None else list(DEFAULT_LINUX_LOG_PATHS)
    events: List[Dict[str, Any]] = []
    missing: List[str] = []
    for path in paths:
        text = _read_text_bounded(path)
        if text is None:
            missing.append(path)
            continue
        events.extend(parse_linux_auth_text(
            text, source=os.path.basename(path), session_id=session_id, limit=limit,
        ))

    for wtmp in (list(wtmp_paths) if wtmp_paths is not None else list(DEFAULT_WTMP_PATHS)):
        try:
            if os.path.isfile(wtmp):
                with open(wtmp, "rb") as fh:
                    blob = fh.read(_MAX_LOG_BYTES)
                events.extend(parse_wtmp(blob, session_id=session_id, limit=limit))
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"[取证] 读取 {wtmp} 失败: {exc}")

    if not events:
        return _timeline(
            session_id=session_id, platform="linux", status="SKIPPED", events=[],
            reason=("未找到可读的认证日志：" + ", ".join(paths)) if missing
            else "认证日志存在但没有可识别的事件",
        )
    logger.info(f"[取证] Linux 认证日志采集完成：{len(events)} 条时间线条目")
    return _timeline(
        session_id=session_id, platform="linux", status="OK", events=events,
    )


async def collect_host_timeline(
    session_id: str,
    *,
    platform: Optional[str] = None,
    limit: int = MAX_EVENTS,
    log_paths: Optional[Sequence[str]] = None,
    wtmp_paths: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """采集本机主机侧时间线。**只读**，失败一律降级为 `SKIPPED` + 原因，不抛。"""
    plat = (platform or "").strip().lower()
    if not plat:
        plat = "windows" if sys.platform.startswith("win") else (
            "linux" if sys.platform.startswith("linux") else sys.platform
        )
    try:
        if plat == "windows":
            return await _collect_windows(session_id=session_id, limit=limit)
        if plat == "linux":
            return _collect_linux(
                session_id=session_id, limit=limit,
                log_paths=log_paths, wtmp_paths=wtmp_paths,
            )
        return _timeline(
            session_id=session_id, platform=plat, status="SKIPPED", events=[],
            reason=f"不支持的主机平台：{plat}",
        )
    except Exception as exc:  # noqa: BLE001 - Bottom-line: collection never interrupts scanning
        logger.warning(f"[取证] 主机时间线采集异常，降级为 SKIPPED: {exc}")
        return _timeline(
            session_id=session_id, platform=plat, status="SKIPPED", events=[],
            reason=f"采集异常: {exc}",
        )


# ============================================================
# ============================================================
class _TimelineAction:
    """`playbook_ir` 期望的最小动作契约（`.url` / `.params` / `.seq` / `.verb`）。"""

    __slots__ = ("url", "params", "seq", "verb")

    def __init__(self, url: str, params: Dict[str, Any], seq: int, verb: str = "GET"):
        self.url = url
        self.params = params
        self.seq = seq
        self.verb = verb


class _TimelinePlaybook:
    """`playbook_ir` 期望的最小剧本契约。"""

    __slots__ = ("id", "title", "domain", "feature", "invariant", "expected_state",
                 "source", "actions")

    def __init__(self, session_id: str, events: Sequence[Dict[str, Any]]):
        self.id = f"host-timeline:{session_id or 'unknown'}"
        self.title = "主机侧取证时间线"
        self.domain = "host_forensics"
        self.feature = "主机事件时间线"
        self.invariant = "identity"
        self.expected_state = "无未授权登录/提权"
        self.source = "forensics_host_collector"
        self.actions = [
            _TimelineAction(
                url=str(e.get("url") or ""),
                params={"event_id": e.get("event_id"), "kind": e.get("kind")},
                seq=idx + 1,
            )
            for idx, e in enumerate(events) if str(e.get("url") or "").strip()
        ]


def timeline_to_playbooks(timeline: Dict[str, Any]) -> List[_TimelinePlaybook]:
    """时间线 → playbook 形态（`playbook_ir` 的输入契约）。

    只把**带 URL 的事件**转成动作：主机内部事件（登录/提权/建用户）没有"端点"概念，
    硬造 endpoint 等于伪造 IR（宁缺毋滥）。
    """
    if not isinstance(timeline, dict):
        return []
    events = timeline.get("events")
    if not isinstance(events, list) or not events:
        return []
    book = _TimelinePlaybook(str(timeline.get("scan_session_id") or ""), events)
    return [book] if book.actions else []


def ir_from_timeline(timeline: Dict[str, Any], target: str = "") -> Dict[str, Any]:
    """时间线 → business IR（交给 `engines.playbook_ir`）。

    **本模块内**的 `playbooks_to_ir` 调用点；`playbooks_to_ir` 在生产中另有真实
    调用点（剧本线兜底 IR：`ai/orchestration/phases/phases_taskgen.py:300-303`），
    故这里**不是**全仓唯一调用点（2026-10-10 更正）。

    删掉本函数里那行 `return playbooks_to_ir(...)`，
    `tests/test_forensics_collector.py::test_timeline_reaches_playbook_ir` 必红。

    诚实边界：本函数目前**只有测试消费**（生产链路由
    `collect_host_timeline` → 报告相位 `phases_report.collect_host_forensics_for_report`
    承担，见 `tests/test_forensics_collector.py::test_report_phase_is_a_real_production_call_site`）。
    任何异常都退回最小合法 IR（fail-closed，不阻断流水线）。
    """
    try:
        from vulnclaw.engines.playbook_ir import playbooks_to_ir

        return playbooks_to_ir(timeline_to_playbooks(timeline), target or "")
    except Exception as exc:  # noqa: BLE001 - Do not block evidence collection if IR bridge is abnormal.
        logger.debug(f"[取证] 时间线 → IR 桥失败（忽略）: {exc}")
        return {
            "version": "ir-1", "source": "host-forensics",
            "target": str(target or ""), "endpoints": [],
            "invariants": [], "goals": [],
        }


def _timeline_to_csv(timeline: Dict[str, Any]) -> str:  # pragma: no cover - Reserved
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["time", "source", "kind", "event_id", "actor", "detail", "url"])
    for e in timeline.get("events") or []:
        writer.writerow([
            e.get("time", ""), e.get("source", ""), e.get("kind", ""),
            e.get("event_id", ""), e.get("actor", ""), e.get("detail", ""),
            e.get("url", ""),
        ])
    return buf.getvalue()
