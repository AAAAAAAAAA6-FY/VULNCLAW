# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/protocol_fuzz_engine.py
"""协议 fuzzing 引擎（`boofuzz`，**默认关闭 + 白名单 + 预算上限**，补 GAP_CLOSURE_PLAN P2-3）。

## 0. 为什么这道闸门必须是三重的（设计前提，勿"优化"掉）

`core/danger_guard.py:26-41` 的 `DANGEROUS_OPS` 与 `:70-186` 的 `TOOL_DANGER_PROFILES`
对**双用途工具**在 `COMPLIANCE_MODE`（默认 True，见 `config/settings.py`）下的口径是
"命中即硬拒"——例如 `nmap --script modbus-discover` 被拒而 `nmap -Pn -p 1 -sT` 放行。

**协议 fuzzing 本质就是"往目标发畸形数据"**，与 `--script` 同级危险，且后果比只读脚本探测
严重得多（可能打挂服务、可能触发持久化解析缺陷）。因此本引擎把归档规格
`docs/records/archive/GAP_CLOSURE_PLAN.md:135` 的"强制目标白名单 + 请求预算上限"
实现成**三道由构造保证的闸门**，而不是一句注释：

| 闸门 | 常量 | 行为 |
|---|---|---|
| ① 默认关 | `FUZZ_DEFAULT_ENABLED = False` | 未显式开启 ⇒ 立刻 return + warning，**不做任何归一以外的准备** |
| ② 目标白名单 | `DEFAULT_FUZZ_ALLOWLIST: Tuple[str, ...] = ()` | 空白名单 ⇒ **一律拒绝**（fail-closed，无回环豁免） |
| ③ 请求预算上限 | `MAX_REQUESTS = 200` / `MAX_REQUESTS_HARD_CAP = 500` | 语料 > 预算 ⇒ 只发前 N 条并 warning；用尽 ⇒ warning"提前停止（不是完成了）" |

三道闸门**任何一道不满足都不发包**。特别注意②：空 `()` 是默认值，所以即使有人只把
`FUZZ_DEFAULT_ENABLED` 改成 True 而忘了配白名单，结果仍然是"拒绝"而不是"扫全网"——
这正是 `ad_enum_engine.py:171-197 _authority_allows` 的口径（无回环豁免）。

## 1. `boofuzz` 未安装时的口径（**顶层绝不 import**）

`boofuzz` 现在**没装**。若在模块顶层 `import boofuzz`，`engines/__init__.py:203-209`
的 `ENGINE_REGISTRY` 自动汇总（以及 `core/scanner._do_load_engines` 的 `inspect.getmembers`
发现）会在包加载期直接抛 `ImportError` ⇒ **炸掉整个引擎表**，不只是这一个引擎。
故本模块顶层零 `boofuzz` 引用，只在 `_load_boofuzz()` 里惰性 import。

缺失时的措辞**必须**说清"未执行 ≠ 无风险"（本项目头号缺陷族：把"没跑"说成"没问题"）。
2026-11-24（清单 #5 实跑收口）：boofuzz 缺席时**降级 stdlib socket 直发**（`_StdlibTarget`），
出网语义等价（真实 socket、不伪造源地址），闸门/预算/差分判据全部不变，且降级必须 warning 留痕——
"零发包"只允许出现在"三闸未开"或"基线无响应"，不再出现在"依赖缺席"。

## 2. 不做空壳：哪些逻辑不依赖 `boofuzz`、且可被独立测试

`boofuzz` 只承担**唯一出网那一步**（`SocketConnection` / `Target.send`）。其余全部是
纯函数，照样完整、可单测：

- `_parse_allowlist_entry` / `_parse_allowlist`：授权条目归一（裸主机 / `host:port` / 完整 URL / IPv6 / 通配）；
- `_target_allowed(host, allowlist, port=None)`：白名单判定（纯函数，见 §4）；
- `_resolve_fuzz_target(target, spec)`：目标归一（纯函数，见 §5）；
- `_expand_cases(spec)`：**预构造确定性语料**——协议报文按字段切段，每段给出
  字段路径 + 原始字节，变异时只替换某一段。全部纯 Python，不需要 `boofuzz`。
  不做随机变异是刻意的：确定性语料 ⇒ 每次运行的请求序列逐字节可复现 ⇒ 人工复核可重放。

## 3. 覆盖面（协议 / 字段）与**刻意不做**的协议

已实现报文构造的协议（全部**只读语义**：只发查询/读取类报文，不含任何写操作）：

| name | 端口 | 传输 | 覆盖字段（变异点） |
|---|---|---|---|
| `dns` | 53 | UDP | header.id/flags/qdcount/ancount/nscount/arcount、question.name_len/name/qtype/qclass |
| `mdns` | 5353 | UDP | 同 dns（flags=0、qclass 带 QU 位） |
| `llmnr` | 5355 | UDP | 同 dns（LLMNR 查询语义） |
| `nbns` | 137 | UDP | header.*、question.name_len/name（NetBIOS 32 字节编码）、qtype/qclass |
| `snmp` | 161 | UDP | **BER 各级 length 八位组**（栈溢出经典面）、pdu.type、request_id、error_status/error_index、oid/value |
| `ntp` | 123 | UDP | li_vn_mode、stratum、poll、precision、root_delay/dispersion、ref_id、四个时间戳 |

外加协议无关的整包异常：截断到 0/1/4/len//2 字节、追加 64 字节 `\x00`、前置 4 字节 `\xff`。

**刻意不做**（写进代码是为了防止后来者"顺手补上"，理由是硬约束不是偏好）：

- **Modbus / MQTT / AMQP / Redis / Memcached / TFTP** —— 含**写操作或键空间破坏**
  （TFTP `WRQ` 会在服务端落盘；Modbus 写功能码 05/06/15/16 在任何授权下都可能造成生产事故，
  与 `GAP_CLOSURE_PLAN.md:133` P2-1「OT 只读、禁止写功能码」同一条纪律）。
- **SMB / DCERPC** —— 会话状态型，写动作不可控。
- **HTTP** —— 已有 XSS/SQLi/SSRF 等 HTTP 面引擎；HTTP fuzzing 的主要收益是 DoS，
  而本引擎**不做 DoS 检测**（基线无响应即停，见 §6）。
- 另：DNS/mDNS/LLMNR/NBNS 属**放大攻击面**（RFC 4892）。本引擎**只经真实 socket 发包、
  绝不伪造源地址**（`boofuzz.SocketConnection` 天然如此），不给放大提供任何能力。

## 4. 白名单判定口径：`_target_allowed(host, allowlist, port=None) -> bool`

照 `ad_enum_engine.py:171-197` 的两条口径，并**在此之上主动收紧**：

1. **无回环豁免**——`127.0.0.1` 不是万能通行证（`url_in_scope` 对回环一律放行，
   `core/http_client.py:121-122`，那是给只读上界检查用的，不能拿来当授权）。
2. **端口只在两侧都显式给出时才比对**（`port` 参数为 `None` 时完全不比对）。
3. **收紧：默认要求 host 完全相等**。`ad_enum` 允许"子域也算"（它只做只读枚举）；
   本引擎发畸形数据，**只有白名单里显式写了 `*.example.com` 这种通配条目才享受子域匹配**。
   未写通配 ⇒ `sub.example.com` 不被 `example.com` 条目授权。
4. **fail-closed**：host 为空 / 白名单为空 / 条目全解析不出 host ⇒ 一律 `False`。

### ⚠️ 已知取舍：端口隔离在调用侧被刻意放弃（残留风险，必须知情）

调度层 `ai/orchestration/phases/phases_executor.py:2197-2202` 传入的 `authorities` 是
`_scan_authorized_hosts(self)`（`:170-206`），条目形如 `https://127.0.0.1:8090/`——
带的是**扫描端口（HTTP 8090）**，而 fuzzing 要连的是**协议自有端口（DNS 53）**。
两者语义不同，硬比对会让本引擎 **100% 零产出**（正是 `ad_enum_engine.py:95-118`
docstring 记的那个"注册了、被调度了、却零产出"形态）。

⇒ 引擎调用 `_target_allowed(host, allowlist)` 时**故意不传 `port`**：
**授权粒度是"主机"，不是"主机:端口"**。边界因此是：拿到某主机的扫描授权 ⇒ 可对该主机的
上述只读协议默认端口发畸形包。**若将来要端口隔离，正确做法是让调度层额外传一条
`scheme://host:port` 的协议授权条目，而不是在本引擎里猜端口。**

## 5. 必须自己归一 target（`ad_enum_engine.py:95-118` 的实测教训）

调度器传下来的是**扫描目标**（`https://target/`），不是协议端点。不归一就拼出
`dns://dns://127.0.0.1:53/:53/` 这种永远失败的垃圾 ⇒ "注册了、被调度了、也拿到授权了，
却 100% 零产出"。`_resolve_fuzz_target` 的端口策略与 `ad_enum` 同构：

- 裸主机 / `host:port`（无 scheme）⇒ 视为**协议端点**，沿用其显式端口；
- `scheme://` 且 scheme 属于本协议的 `spec.schemes` ⇒ 沿用其显式端口，否则用协议默认端口；
- 其余 scheme（`http(s)` / `ws(s)` / 无关协议）⇒ 其端口与本协议**无关**，一律用协议默认端口；
- 解析不出 host ⇒ 返回 `("", 0)`，调用方 **fail-closed 拒绝**（不因解析失败而放行）。

## 6. 判据：基线差分，且**超时绝不等于"没有漏洞"**

本引擎**不做 DoS 检测**，因此判定完全建立在差分上：

1. 先发**基线报文**（各字段的原始字节拼接，未变异）。
2. 基线**无响应** ⇒ **不发任何畸形包**，一条 warning 说明"基线即无响应 ⇒ fuzzing **未执行**
   （目标不可达 / 未监听该协议端口），不等于无风险"，返回 `[]`。
3. 基线有响应 ⇒ 逐条发送变异用例，按用例判定：
   - `connection_closed` / `connection_reset`（发包抛异常）⇒ **出 finding**（Medium/Low，
     evidence 写明"基线有响应，本例触发 `<异常>`"）；
   - `no_response`（基线有响应、本例超时）⇒ **出 finding，但 severity=Low、confidence=Low**，
     evidence 明写"**无响应 ≠ 已确认漏洞**，需人工复核"——**绝不静默当成"没有漏洞"**；
   - `responded`（有响应）⇒ 不出 finding。
4. 语料 > 预算 ⇒ 只发前 N 条并 **warning"只覆盖了前 N/M 条变异（不是完整覆盖）"**；
   预算用尽 ⇒ **warning"因预算耗尽提前停止（不是完成了）"**。

判定与告警的措辞集合见 §7 的「没跑 vs 跑了没问题」对照。

## 7. 「没跑」与「跑了没问题」必须是两句话（本项目头号缺陷族）

| 情形 | 日志 | 覆盖率账本 |
|---|---|---|
| 未开启 / 白名单为空 / 不在白名单 / 目标归一失败 | `logger.warning(... 未执行 ...)` | `record_blocked` |
| `boofuzz` 未安装 | `logger.warning(... 降级 stdlib socket 直发（闸门/预算/判据不变）...)` | 降级实发，账本照常 `record_run` |
| 基线无响应 | `logger.warning(... fuzzing **未执行**（目标不可达）...)` | `record_failed` |
| 语料超预算被截断 / 预算耗尽 | `logger.warning(... 不是完整覆盖 / 不是完成了 ...)` | `record_run`（findings 照实） |
| 全部用例已发完且无异常 | `logger.info(... 已发完 M 条用例，未观察到异常响应 ...)` | `record_run(findings=0)` |
"""
from __future__ import annotations

import asyncio
import hashlib
import socket
import time
from dataclasses import dataclass, field as _dc_field
from typing import Any, Callable, Dict, Iterable, List, NamedTuple, Optional, Tuple

from vulnclaw.core.logger import logger
from vulnclaw.engines.base import BaseEngine

__all__ = ["ProtocolFuzzEngine", "MAX_REQUESTS", "MAX_REQUESTS_HARD_CAP"]

# ============================================================================
# ============================================================================
# ⛔ Do not assume that 'no one calls it' makes the default off redundant. This engine's `requires_artifact = False`.
FUZZ_DEFAULT_ENABLED = False

# ============================================================================
# Gate two: whitelist default value = empty (empty ⇒ all are rejected).
# ============================================================================
DEFAULT_FUZZ_ALLOWLIST: Tuple[str, ...] = ()

# ============================================================================
# ============================================================================
MAX_REQUESTS = 200
MAX_REQUESTS_HARD_CAP = 500

# Single packet send/receive timeout (seconds). Timeout is 'no response' evidence under §6, not 'no problem'.
REQUEST_TIMEOUT = 5.0
_EVIDENCE_LIMIT = 500
MAX_FINDINGS = 20
EXCLUDED_PROTOCOLS: Dict[str, str] = {
    "modbus": "含写功能码（05/06/15/16），任何授权下都可能造成生产事故（见 GAP_CLOSURE_PLAN P2-1 的 OT 只读纪律）",
    "mqtt": "含 CONNECT/PUBLISH 写操作，且会污染 broker 会话状态",
    "redis": "含写命令，直接破坏目标键空间",
    "memcached": "含写命令",
    "tftp": "WRQ 会在服务端落盘（写文件系统）",
    "smb": "会话状态型，写动作不可控",
    "http": "HTTP 面已有 XSS/SQLi/SSRF 等引擎；HTTP fuzzing 的主要收益是 DoS，而本引擎不做 DoS 检测",
}

# ============================================================================
# ============================================================================
_NUMERIC_MUTATIONS: Dict[int, Tuple[int, ...]] = {
    1: (0x00, 0xFF),
    2: (0x0000, 0xFFFF, 0x8000, 0x7FFF, 0x00FF, 0xFF00),
    4: (0x00000000, 0xFFFFFFFF, 0x80000000, 0x7FFFFFFF),
}
_TEXT_MUTATIONS: Tuple[bytes, ...] = (
    b"",
    b"\x00",
    b"\xc0\x0c",
    b"A" * 63,
    b"A" * 64,
    b"A" * 255,
)
_KIND_WIDTH: Dict[str, int] = {"u8": 1, "u16": 2, "u32": 4}
_WHOLE_MESSAGE_MUTATIONS: Tuple[Tuple[str, Callable[[bytes], bytes]], ...] = (
    ("truncate_to_0", lambda b: b""),
    ("truncate_to_1", lambda b: b[:1]),
    ("truncate_to_4", lambda b: b[:4]),
    ("truncate_to_half", lambda b: b[: len(b) // 2]),
    ("append_64x00", lambda b: b + b"\x00" * 64),
    ("prepend_4xff", lambda b: b"\xff" * 4 + b),
)


@dataclass(frozen=True)
class Field:
    """报文的一个可变异字段段。

    `data` 必须是**基线值**的原始字节；所有字段按顺序拼接即基线报文。
    `extra` 是该字段特有的协议语义变异（并入通用数值变异）。
    """

    name: str
    data: bytes
    kind: str  # u8 | u16 | u32 | text | bytes
    extra: Tuple[bytes, ...] = ()


@dataclass(frozen=True)
class FuzzCase:
    """一条待发送的畸形请求（**纯数据，不依赖 boofuzz**）。"""

    protocol: str
    host: str
    port: int
    transport: str
    field: str
    mutation: str
    data: bytes
    note: str = ""


class AllowEntry(NamedTuple):
    """白名单条目的归一结果。"""

    scheme: str
    host: str
    port: Optional[int]
    wildcard: bool


@dataclass(frozen=True)
class ProtocolSpec:
    """一个可 fuzz 的只读协议及其基线报文构造器。"""

    name: str
    label: str
    default_port: int
    transport: str  # "udp" | "tcp"
    schemes: Tuple[str, ...]
    builder: Callable[[], List[Field]] = _dc_field(repr=False, default=list)


# ============================================================================
# ============================================================================
def _normalize_host(raw: Any) -> str:
    """把裸 host 归一成合法形态；**不合法就返回 `""`**（交调用方 fail-closed）。

    为什么要单独一道校验：`///` 这类输入既没有 `://` 也没有 `:`，若直接当"裸主机"接收，
    就会得到 `"///"` 这样一个被白名单判定的**垃圾 host**。判定垃圾比判定合法容易，
    所以这里采白名单式字符集：主机名只允许 `a-z0-9.-_`，IPv6 字面量只允许十六进制与 `:`、
    并要求成对 `::` 或至少 8 组（不可解析就当不合法，不去猜）。
    """
    host = str(raw or "").strip().lower().rstrip(".")
    if not host or len(host) > 253:
        return ""
    if ":" in host:
        body = host.strip("[]")
        if not body or any(ch not in "0123456789abcdef:" for ch in body):
            return ""
        # At least one compression segment or 8 groups of 16 bits must be full, otherwise it is not a valid IPv6 literal.
        if "::" not in body and len([g for g in body.split(":") if g]) < 8:
            return ""
        return body
    if any(ch not in "abcdefghijklmnopqrstuvwxyz0123456789.-_" for ch in host):
        return ""
    if host.startswith(".") or host.endswith(".") or ".." in host:
        return ""
    return host


def _valid_port(port: Optional[int]) -> Optional[int]:
    """端口必须落在 `1..65535`；越界/缺失返回 `None`（交调用方 fail-closed）。"""
    try:
        value = int(port)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    return value if 1 <= value <= 65535 else None


def _split_host_port(raw: str) -> Tuple[str, Optional[int]]:
    """拆 `host` / `host:port` / `[v6]` / `[v6]:port`。拆不出端口返回 `None`。"""
    text = str(raw or "").strip()
    if not text:
        return "", None
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            return "", None
        host = text[1:end]
        tail = text[end + 1:]
        if tail.startswith(":") and tail[1:].isdigit():
            return host, int(tail[1:])
        return host, None
    if text.count(":") == 1:
        host, _, port_text = text.partition(":")
        if port_text.isdigit():
            return host, int(port_text)
        return host, None
    return text, None


def _parse_allowlist_entry(entry: Any) -> Optional[AllowEntry]:
    """把一条授权条目归一成 `AllowEntry`；解析不出 host ⇒ `None`（跳过，不报错）。

    接受的形态（调度层两种都会传）：裸主机 `dc.corp.local` / `dc.corp.local:636` /
    完整 URL `https://dc.corp.local:636/path?q=1` / 通配 `*.corp.local` / IPv6 `[::1]:53`。
    """
    raw = str(entry or "").strip()
    if not raw:
        return None
    scheme = ""
    if "://" in raw:
        head, _, tail = raw.partition("://")
        scheme = head.strip().lower()
        raw = tail
    if "/" in raw:
        raw = raw.split("/", 1)[0]
    if "@" in raw:
        raw = raw.rsplit("@", 1)[1]
    host, port = _split_host_port(raw)
    wildcard = host.startswith("*.")
    if wildcard:
        host = host[2:].strip()
    host = _normalize_host(host)
    if not host:
        return None
    if port is not None and _valid_port(port) is None:
        return None
    return AllowEntry(scheme=scheme, host=host, port=port, wildcard=wildcard)


def _parse_allowlist(allowlist: Optional[Iterable[str]]) -> List[AllowEntry]:
    """归一整份白名单，丢弃解析失败的条目（它们既不放行也不报错，只是不匹配）。"""
    out: List[AllowEntry] = []
    for entry in allowlist or ():
        parsed = _parse_allowlist_entry(entry)
        if parsed is not None:
            out.append(parsed)
    return out


def _target_allowed(
    host: str, allowlist: Optional[Iterable[str]], port: Optional[int] = None
) -> bool:
    """`host` 是否被**显式白名单**授权。

    与 `ad_enum_engine._authority_allows` 的共同口径（勿偏离）：

    1. **无回环豁免**——`127.0.0.1` / `::1` 不因"是本地"而自动放行。
    2. **端口只在两侧都显式给出时才比对**：本函数的 `port` 为 `None` 时完全不比对；
       给了 `port` 且条目也给了端口，才要求相等（授权条目常只写主机名，避免误拒）。

    本引擎的**收紧**（相对 ad_enum）：

    3. 默认要求 host **完全相等**；只有条目显式写 `*.corp.local` 才享受子域匹配。
       理由：ad_enum 只做只读枚举，而本引擎发畸形数据，"主机的某个子域"不是同一件事。

    fail-closed：host 为空、白名单为空/全是坏条目 ⇒ 一律 `False`（**没有例外分支**）。
    """
    target_host = _normalize_host(host)
    if not target_host:
        return False
    entries = _parse_allowlist(allowlist)
    if not entries:
        return False
    for entry in entries:
        if entry.wildcard:
            matched = target_host == entry.host or target_host.endswith("." + entry.host)
        else:
            matched = target_host == entry.host
        if not matched:
            continue
        if port is not None and entry.port is not None and int(port) != int(entry.port):
            continue
        return True
    return False


# ============================================================================
# ============================================================================
class RequestBudget:
    """硬上限请求预算。`0` / 负数 / 非法值**不表示无限**，而是被夹到 `MAX_REQUESTS`。

    `clamped_from` 记录**调用方原始值被改写**这件事，`_resolve_budget` 靠它产说明：

      * `0` —— 原值是 `0`/负数/`None`/非数字（这几类都无法保留，一律记 0）
      * `>0` —— 原值合法但超过 `MAX_REQUESTS_HARD_CAP`，记原值
      * `None` —— 原值被原样采纳，无改写

    ⚠️ 2026-10-12 修正：初版把 `if parsed <= 0: parsed = MAX_REQUESTS` 放在
    赋值 `clamped_from` **之前**，导致 `clamped_from` 只可能在"夹到硬上限"时非 None
    ⇒ `_resolve_budget` 的 `clamped_from <= 0` 分支成了**死代码**，传
    `max_requests=0` / `None` / `'abc'` 会被**静默**改成 200 且不产任何说明，
    而 `_resolve_budget` 的 docstring 却承诺「`说明` 非空表示调用方的值被改写了」——
    文档承诺与实际行为不符（本仓库头号缺陷族：静默降级无痕迹）。
    """

    def __init__(self, limit: Any = MAX_REQUESTS) -> None:
        try:
            parsed = int(limit)
        except (TypeError, ValueError):
            parsed = 0
        _rewritten = parsed <= 0
        if _rewritten:
            parsed = MAX_REQUESTS
        self.limit = min(parsed, MAX_REQUESTS_HARD_CAP)
        self.requested = 0
        self.sent = 0
        if _rewritten:
            self.clamped_from: Optional[int] = 0
        elif self.limit != parsed:
            self.clamped_from = parsed
        else:
            self.clamped_from = None

    @property
    def remaining(self) -> int:
        return max(0, self.limit - self.requested)

    @property
    def exhausted(self) -> bool:
        return self.requested >= self.limit

    def try_take(self, count: int = 1) -> bool:
        """预留 `count` 条预算；够则扣并返回 True，不够返回 False（不扣）。"""
        if count <= 0:
            return True
        if self.remaining < count:
            return False
        self.requested += count
        return True

    def commit(self, count: int = 1) -> None:
        """记账"实际发出"条数。**允许负数**（基线报文发完要回退，见 `_fuzz_one_protocol`）。

        `requested`（计划预留）与 `sent`（实际发出）必须分两个字段：前者是**闸门**
        （决定能发多少），后者是**日志口径**（"实际发出 N 个畸形请求"这句话的依据）。
        合成一个字段的结果就是"日志报 0 个请求"——报表说没发过，实际发了几十个。
        """
        self.sent = max(0, self.sent + int(count))


def _resolve_budget(raw: Any) -> Tuple[RequestBudget, str]:
    """归一预算。返回 `(budget, 说明)`；`说明` 非空表示**调用方的值被改写**了。"""
    budget = RequestBudget(raw)
    if budget.clamped_from is not None:
        if budget.clamped_from <= 0:
            note = (
                f"max_requests={raw!r} 不是合法预算"
                f"（不接受 0/负数/非数字 = 无限），"
                f"已改用默认值 {MAX_REQUESTS}"
            )
        else:
            note = (
                f"max_requests={raw!r} 超过硬上限 {MAX_REQUESTS_HARD_CAP}，已夹到硬上限"
            )
        return budget, note
    return budget, ""


# ============================================================================
# ============================================================================
def _resolve_fuzz_target(target: Any, spec: ProtocolSpec) -> Tuple[str, int]:
    """把调度层给的 `target` 归一成 `(host, port)`；解析不出 host ⇒ `("", 0)`。

    端口策略（与 `ad_enum_engine._resolve_target` 同构）：
      - 裸主机 / `host:port`（无 scheme）⇒ 视为本协议端点，沿用其显式端口；
      - scheme 属于 `spec.schemes` ⇒ 沿用其显式端口，否则用 `spec.default_port`；
      - 其他 scheme（`http(s)` 等）⇒ 其端口与本协议**无关**，一律用 `spec.default_port`。

    解析失败返回空 host，调用方据此 **fail-closed 拒绝**（不因解析失败而放行）。
    host 还要过 `_normalize_host` 字符白名单，否则 `"///"` 这类输入会被当成合法裸主机
    带进白名单判定（`_normalize_host` 定义见上）。
    """
    fallback = int(spec.default_port)
    raw = str(target or "").strip()
    if not raw:
        return "", 0

    if "://" not in raw:
        host, port = _split_host_port(raw)
        host = _normalize_host(host)
        if not host:
            return "", 0
        if port is not None and _valid_port(port) is None:
            return "", 0
        return host, (int(port) if port else fallback)

    from urllib.parse import urlparse

    try:
        parsed = urlparse(raw)
    except Exception:  # noqa: BLE001 - Do not guess or allow bad targets
        return "", 0
    host = _normalize_host(parsed.hostname)
    if not host:
        return "", 0
    scheme = (parsed.scheme or "").lower()
    try:
        explicit_port = int(parsed.port) if parsed.port else None
    except ValueError:
        return "", 0
    if explicit_port is not None and _valid_port(explicit_port) is None:
        return "", 0
    if scheme in spec.schemes and explicit_port:
        return host, explicit_port
    return host, fallback


# ============================================================================
# Baseline message construction (pure Python, zero dependencies).
# ============================================================================
def _dns_like_fields(
    *,
    tid: int = 0x1234,
    flags: int = 0x0100,
    qd: int = 1,
    an: int = 0,
    ns: int = 0,
    ar: int = 0,
    name: Tuple[str, ...] = ("www", "example", "com"),
    qtype: int = 1,
    qclass: int = 1,
) -> List[Field]:
    """DNS 系（dns/mdns/llmnr 共用骨架）的字段切分。

    ⚠️ DNS 报文**没有**独立的"名字长度前缀字节**——标签长度是标签自身的第一个字节**。
    若在编码名之前再补一个总长字节（第一版就是这么写的 `question.name_len = len(encoded)`），
    解析器会把该字节当成首个标签长度（0x11），于是把 "www\\0example\\0com\\0" 整段当成
    一个 17 字节标签读走，后面 qtype/qclass 整体错位 ⇒ 服务端回 FORMERR / 静默丢弃
    ⇒ 基线无响应 ⇒ 差分判据从第一步就是假的。

    所以可变点取**首个标签的长度字节**本身（`question.first_label_len`），
    它的越界值（0/0x3f/0x40/0xff）正是标签长度字段的经典溢出面。
    （NetBIOS 确实有独立的 0x20 前缀字节，那边由 `_nbns_fields` 单独承担，不要混用。）
    """
    labels: List[bytes] = []
    for label in name:
        raw = str(label).encode("ascii", "replace")[:63]
        labels.append(bytes([len(raw)]) + raw)
    if not labels:
        labels = [b"\x00"]
    first_label_len = labels[0][:1]
    # The first tag only splits the 'length byte' into an independent field, **the tag body must be retained** (the first version mistakenly wrote it).
    encoded = labels[0][1:] + b"".join(labels[1:]) + b"\x00"
    return [
        Field("header.id", int(tid).to_bytes(2, "big"), "u16", (b"\x00\x00",)),
        Field("header.flags", int(flags).to_bytes(2, "big"), "u16", (b"\x00\x00", b"\x81\x80")),
        Field("header.qdcount", int(qd).to_bytes(2, "big"), "u16", (b"\x00\x00",)),
        Field("header.ancount", int(an).to_bytes(2, "big"), "u16", (b"\x00\x01",)),
        Field("header.nscount", int(ns).to_bytes(2, "big"), "u16", (b"\x00\x01",)),
        Field("header.arcount", int(ar).to_bytes(2, "big"), "u16", (b"\x00\x01", b"\xff\xff")),
        Field("question.first_label_len", first_label_len, "u8", (b"\x00", b"\x3f", b"\x40", b"\xff")),
        Field("question.name_rest", encoded, "text"),
        Field("question.qtype", int(qtype).to_bytes(2, "big"), "u16", (b"\x00\x00", b"\xff\xff")),
        Field("question.qclass", int(qclass).to_bytes(2, "big"), "u16", (b"\x00\x00", b"\xff\xff")),
    ]


def _nbns_fields() -> List[Field]:
    """NetBIOS Name Service（UDP 137）：12 字节头 + 一级编码名 + 类型/类。

    ⚠️ 基线长度 = 12 + 1（名字长度 0x20）+ 32（一级编码名）+ 1（作用域）+ 2 + 2 = **50**
    （RFC 1002 §4.2.2.1）。

    一级编码规则（写错了服务端会**直接丢弃**，基线无响应 ⇒ 差分判据从第一步就是假的）：

    * 每个 ASCII 字符 `c` 拆成两个半字节 `c>>4` / `c&0x0F`，**每个半字节各占一字节**
      ⇒ 16 个字符 = 32 字节；
    * 这 16 个字符里，**首字符占 2 字节**、**末位是校验位**（把 15 位校验和当作一个
      字符来编码，基线用标准值 'P'）⇒ 名字体本身只补到 **15** 个字符：
      `2 + 14×2 + 2 = 32`。补到 16 个字符会算出 34 字节，报文长度错 ⇒ 丢弃；
    * 不可编码字符（非 0x20–0x7E 可打印 ASCII）会让一级编码不成立，基线只用大写名；
    * `question.name_len` 承担那个 0x20 前缀字节，`question.encoded_name` 内**不得**再放一份
      （重复放 ⇒ 51 字节且首字节语义错位）。
    """
    raw_name = b"VULNCLAW"  # Must be an encodable set: 0x20–0x7E printable ASCII.

    def nb_char(c: int) -> bytes:
        """单个 NetBIOS 字符 → 两个半字节（tuple 形式；`bytes(a, b)` 是「str+编码名」重载，传 int 会 TypeError）。"""
        if not (0x20 <= c < 0x7F):
            raise ValueError("NetBIOS 名只允许可打印 ASCII：%r" % c)
        return bytes(((c >> 4) & 0x0F, c & 0x0F))

    body = (raw_name + b" " * 15)[:15]
    first = bytes([(raw_name[0] >> 4) & 0x0F, raw_name[0] & 0x0F])
    encoded_tail = (
        first
        + b"".join(nb_char(c) for c in body[1:])
        + bytes([(ord("P") >> 4) & 0x0F, ord("P") & 0x0F])
    )
    assert len(encoded_tail) == 32, len(encoded_tail)

    encoded_name = encoded_tail + b"\x00"
    return [
        Field("header.id", (0x1234).to_bytes(2, "big"), "u16", (b"\x00\x00",)),
        Field("header.flags", (0x0110).to_bytes(2, "big"), "u16", (b"\x00\x00", b"\x85\x00")),
        Field("header.qdcount", (1).to_bytes(2, "big"), "u16", (b"\x00\x00",)),
        Field("header.ancount", (0).to_bytes(2, "big"), "u16", (b"\x00\x01",)),
        Field("header.nscount", (0).to_bytes(2, "big"), "u16", (b"\x00\x01",)),
        Field("header.arcount", (0).to_bytes(2, "big"), "u16", (b"\x00\x01", b"\xff\xff")),
        Field("question.name_len", bytes([len(encoded_tail)]), "u8", (b"\x00", b"\xff", b"\x21")),
        Field("question.encoded_name", encoded_name, "text"),
        Field("question.qtype", (0x0021).to_bytes(2, "big"), "u16", (b"\x00\x00", b"\xff\xff")),
        Field("question.qclass", (0x0001).to_bytes(2, "big"), "u16", (b"\x00\x00", b"\xff\xff")),
    ]


def _snmp_fields() -> List[Field]:
    """SNMPv1 GetRequest（UDP 161）：**BER 各级 length 八位组**是核心变异点。

    超长 length 是解析器栈溢出的经典触发面，因此每一级 length 都单独成段、可独立覆写。

    ⚠️ 基线必须是**合法**的 SNMPv1 报文，否则差分判据从第一步就是假的：
    v1 = `SEQUENCE { version INTEGER, community OCTET STRING, GetRequest-PDU }`，
    PDU 内 = `request-id / error-status / error-index / variable-bindings`。
    少 community 或少 request-id 都不是 v1 ⇒ 目标会直接丢弃 ⇒ 基线无响应
    ⇒ 本引擎会误报「目标不可达」。故各级长度一律由 `ber_len_size` 逐级累加算出来。
    """
    oid = b"\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00"  # 1.3.6.1.2.1.1.1.0 = sysDescr.0
    null_value = b"\x05\x00"
    community = b"public"

    def ber_len_bytes(n: int) -> bytes:
        """短式/长式（0x81 前缀）BER **长度字段**的字节形式（编码的是内容长度，不是总长）。"""
        return bytes([n & 0xFF]) if n < 0x80 else b"\x81" + bytes([n & 0xFF])

    def tlv(tag: int, content: bytes) -> bytes:
        """完整 TLV 字节串。**长度一律由它算** —— 手写 `2 + x + x` 的魔数是本引擎
        第一版出错的根源（漏算自己的 TLV 头 ⇒ 声明长度 > 实际内容 ⇒ 服务端直接丢弃）。
        """
        return bytes([tag]) + ber_len_bytes(len(content)) + content

    version_tlv = tlv(0x02, b"\x00")
    community_tlv = tlv(0x04, community)
    request_id_tlv = tlv(0x02, (0x00000001).to_bytes(4, "big"))
    err_status_tlv = tlv(0x02, b"\x00")
    err_index_tlv = tlv(0x02, b"\x00")
    varbind_tlv = tlv(0x30, oid + null_value)
    varbind_list_tlv = tlv(0x30, varbind_tlv)
    pdu_body = request_id_tlv + err_status_tlv + err_index_tlv + varbind_list_tlv
    pdu_tlv = tlv(0xA0, pdu_body)
    msg_body = version_tlv + community_tlv + pdu_tlv
    return [
        Field("ber.message.tag", b"\x30", "u8", (b"\x31",)),
        Field("ber.message.length", ber_len_bytes(len(msg_body)), "u8", (b"\x7f", b"\x81\x7f", b"\xff")),
        Field("ber.version.tag", b"\x02", "u8"),
        Field("ber.version.length", b"\x01", "u8", (b"\x00", b"\xff")),
        Field("ber.version.value", b"\x00", "u8", (b"\x01", b"\xff", b"\x03")),
        Field("ber.community.tag", b"\x04", "u8"),
        Field("ber.community.length", ber_len_bytes(len(community)), "u8", (b"\x00", b"\xff")),
        Field("ber.community.value", community, "text"),
        Field("ber.pdu.type", b"\xa0", "u8", (b"\xa1", b"\xa2", b"\x81")),
        Field("ber.pdu.length", ber_len_bytes(len(pdu_body)), "u8", (b"\x00", b"\x7f", b"\x81\x7f")),
        Field("ber.request_id.tag", b"\x02", "u8"),
        Field("ber.request_id.length", b"\x04", "u8", (b"\x00", b"\xff")),
        Field("ber.request_id.value", (0x00000001).to_bytes(4, "big"), "bytes", (b"\xff" * 4,)),
        Field("ber.error_status.tag", b"\x02", "u8"),
        Field("ber.error_status.length", b"\x01", "u8", (b"\x00", b"\xff")),
        Field("ber.error_status.value", b"\x00", "u8", (b"\x13", b"\xff")),
        Field("ber.error_index.tag", b"\x02", "u8"),
        Field("ber.error_index.length", b"\x01", "u8", (b"\x00", b"\xff")),
        Field("ber.error_index.value", b"\x00", "u8", (b"\xff",)),
        Field("ber.varbind_list.tag", b"\x30", "u8"),
        Field("ber.varbind_list.length", ber_len_bytes(len(varbind_tlv)), "u8", (b"\x00", b"\x7f", b"\xff")),
        Field("ber.varbind.tag", b"\x30", "u8"),
        Field("ber.varbind.length", ber_len_bytes(len(oid) + len(null_value)), "u8", (b"\x00", b"\x7f", b"\xff")),
        Field("ber.oid", oid, "bytes"),
        Field("ber.value", null_value, "bytes", (b"", b"\x04\xff")),
    ]


def _ntp_fields() -> List[Field]:
    """NTPv4 48 字节报文（客户端请求：LI=0 / VN=4 / Mode=3 ⇒ 0x23）。

    ⚠️ 固定 48 字节，少一个字段就是**报文错长**：服务端会因长度校验直接丢弃 ⇒
    基线无响应 ⇒ 差分判据失效（引擎会把"协议没开"当成"没挂起"）。
    字段清单严格按 RFC 5905 §7.3 顺序，合计 1+1+1+1+4+4+4+8+8+8+8 = 48。
    """
    zero4 = b"\x00" * 4
    zero8 = b"\x00" * 8
    return [
        Field("ntp.li_vn_mode", b"\x23", "u8", (b"\x00", b"\xff", b"\x1b")),
        Field("ntp.stratum", b"\x00", "u8", (b"\x01", b"\xff")),
        Field("ntp.poll", b"\x06", "u8", (b"\x00", b"\xff")),
        Field("ntp.precision", (0xEC).to_bytes(1, "big"), "u8", (b"\x00", b"\xff")),
        Field("ntp.root_delay", zero4, "u32"),
        Field("ntp.root_dispersion", zero4, "u32"),
        Field("ntp.reference_id", zero4, "u32"),
        Field("ntp.reference_timestamp", zero8, "bytes", (b"\xff" * 8,)),
        Field("ntp.orig_timestamp", zero8, "bytes"),
        Field("ntp.recv_timestamp", zero8, "bytes"),
        Field("ntp.tx_timestamp", zero8, "bytes"),
    ]


_PROTOCOLS: Dict[str, ProtocolSpec] = {
    "dns": ProtocolSpec(
        "dns", "DNS 查询（UDP/53）", 53, "udp", ("dns", "dnssec", "udns"), _dns_like_fields
    ),
    "mdns": ProtocolSpec(
        "mdns", "mDNS 查询（UDP/5353）", 5353, "udp", ("mdns", "mdns4", "mdns6"),
        lambda: _dns_like_fields(flags=0x0000, qtype=0x0001, qclass=0x8001, tid=0x0000),
    ),
    "llmnr": ProtocolSpec(
        "llmnr", "LLMNR 查询（UDP/5355）", 5355, "udp", ("llmnr",),
        lambda: _dns_like_fields(flags=0x0000, qclass=0x0001, tid=0x0000),
    ),
    "nbns": ProtocolSpec(
        "nbns", "NetBIOS 名字服务（UDP/137）", 137, "udp", ("nbns", "netbios"), _nbns_fields
    ),
    "snmp": ProtocolSpec(
        "snmp", "SNMPv1 GetRequest（UDP/161）", 161, "udp", ("snmp",), _snmp_fields
    ),
    "ntp": ProtocolSpec(
        "ntp", "NTPv4 客户端请求（UDP/123）", 123, "udp", ("ntp",), _ntp_fields
    ),
}


def _pack(fields: List[Field]) -> bytes:
    return b"".join(f.data for f in fields)


def _expand_cases(spec: ProtocolSpec, host: str, port: int) -> List[FuzzCase]:
    """把基线报文按字段切段展开成**确定性**用例列表（纯函数，无 boofuzz 依赖）。

    顺序固定（字段顺序 × 变异顺序），因此同一目标每次运行发出的请求序列逐字节可复现。
    """
    try:
        fields = list(spec.builder())
    except Exception as exc:  # noqa: BLE001 - If the constructor is broken, it should explicitly fail and not produce empty corpus.
        logger.warning(
            "[ProtocolFuzz] %s 的基线报文构造失败（%s）⇒ fuzzing **未执行**，不等于无风险",
            spec.name, exc,
        )
        return []

    base = _pack(fields)
    if not base:
        logger.warning(
            "[ProtocolFuzz] %s 的基线报文为空 ⇒ fuzzing **未执行**，不等于无风险", spec.name
        )
        return []

    cases: List[FuzzCase] = []
    for idx, fld in enumerate(fields):
        head = _pack(fields[:idx])
        tail = _pack(fields[idx + 1:])
        variants: List[Tuple[str, bytes]] = []
        width = _KIND_WIDTH.get(fld.kind)
        if width:
            for value in _NUMERIC_MUTATIONS[width]:
                variants.append((f"u{width * 8}={value:#x}", value.to_bytes(width, "big")))
        elif fld.kind == "text":
            variants = [(f"text[{len(v)}B]", v) for v in _TEXT_MUTATIONS]
        else:  # bytes
            variants = [("empty", b""), ("0xff*8", b"\xff" * 8)]
        for extra in fld.extra:
            variants.append((f"extra={extra.hex()}", bytes(extra)))
        seen: set = set()
        for label, replacement in variants:
            if replacement in seen and replacement != fld.data:
                continue
            seen.add(replacement)
            cases.append(
                FuzzCase(
                    protocol=spec.name, host=host, port=port, transport=spec.transport,
                    field=fld.name, mutation=label, data=head + replacement + tail,
                    note="字段变异" if replacement != fld.data else "字段重放（对照）",
                )
            )
    for label, mutate in _WHOLE_MESSAGE_MUTATIONS:
        cases.append(
            FuzzCase(
                protocol=spec.name, host=host, port=port, transport=spec.transport,
                field="<whole_message>", mutation=label, data=mutate(base),
                note="整包异常",
            )
        )
    return cases


def _baseline_case(spec: ProtocolSpec, host: str, port: int) -> FuzzCase:
    """未变异的基线报文（差分判据的参照物，见 docstring §6）。"""
    return FuzzCase(
        protocol=spec.name, host=host, port=port, transport=spec.transport,
        field="<baseline>", mutation="baseline", data=_pack(spec.builder()),
        note="基线（未变异）",
    )


# ============================================================================
# ============================================================================
def _load_boofuzz() -> Tuple[Optional[Any], str]:
    """惰性 import `boofuzz`。返回 `(module, "")` 或 `(None, 原因)`。

    ⛔ 顶层绝不能 import 本函数所在之外的东西：本模块会被 `engines/__init__.py` 的
    自动注册与 `core/scanner._do_load_engines` 的 `inspect.getmembers` 加载，
    顶层 `import boofuzz` 失败会**炸掉整个引擎表**（而不只是本引擎不可用）。
    """
    try:
        import boofuzz  # noqa: PLC0415 - The laziness is intentional, see docstring §1
    except ImportError as exc:
        return None, f"ImportError: {exc}"
    except Exception as exc:  # noqa: BLE001 - Package exists but initialization failed (version incompatibility, etc.)
        return None, f"{type(exc).__name__}: {exc}"
    return boofuzz, ""


class _StdlibTarget:
    """`boofuzz` 缺席时的最小降级发送器（stdlib socket 直发，2026-11-24 清单 #5）。

    行为面与 `boofuzz.Target(SocketConnection)` 对齐，只承担"出网这一步"：
    * `send(bytes) -> bytes`：UDP `sendto` 后 `recv`，TCP `sendall` 后 `recv`；
      超时/无响应 ⇒ 返回 `b""`（零长报文同样按 `b""` 计，交差分判据统一裁决）；
    * `close()` / `disconnect()` 幂等，供 `_fuzz_one_protocol` 的 finally 收尾；
    * 经 `getaddrinfo` 解析目标，IPv4/IPv6 字面量与主机名一致对待；
    * 同样**不伪造源地址**（真实 socket 出网，RFC 4892 放大面约束不变）。

    闸门/预算/差分判据全部留在引擎层——降级只替换传输介质，不降级任何闸门。
    """

    def __init__(self, host: str, port: int, transport: str, timeout: float) -> None:
        kind = socket.SOCK_DGRAM if str(transport).lower() == "udp" else socket.SOCK_STREAM
        info = socket.getaddrinfo(host, int(port), type=kind)[0]
        self._udp = kind == socket.SOCK_DGRAM
        self._sock: socket.socket = socket.socket(info[0], kind)
        self._sock.settimeout(timeout)
        self._peer: Optional[Tuple[Any, int]] = info[4]
        if not self._udp:
            self._sock.connect(info[4])
            self._peer = None
        self._closed = False

    def send(self, data: bytes) -> bytes:
        """发送一份数据报/流段并等待响应；超时/无响应返回 `b""`（无响应证据）。"""
        if self._peer is not None:
            self._sock.sendto(data, self._peer)
        else:
            self._sock.sendall(data)
        try:
            return self._sock.recv(4096)
        except (socket.timeout, TimeoutError):
            return b""

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._sock.close()
        except OSError:
            pass

    def disconnect(self) -> None:
        self.close()


def _open_transport(
    boofuzz: Any, host: str, port: int, transport: str, timeout: float
) -> Tuple[Optional[Any], str]:
    """建 `boofuzz.Target`；`boofuzz=None` 时降级 `_StdlibTarget`（stdlib socket 直发）。

    返回 `(target, 警告)`；`target=None` 即不可用。

    boofuzz 各版本的 `SocketConnection` 形参并不一致（`proto` / `recv_timeout` 出现过增删），
    因此逐级降级尝试；**每次降级都产出一条可见 warning**——否则"退化到不带超时的形态"
    会让每个用例都白等默认超时，表现为"扫描极慢"而不是"配置不对"。
    """
    if boofuzz is None:
        # boofuzz 缺席 ⇒ stdlib 降级（_StdlibTarget）：出网语义等价（真实 socket、
        # 不伪造源地址），闸门/预算/差分判据不变；失败必须返回 None 让调用方按
        # "未执行"留痕，绝不静默放空。
        try:
            return _StdlibTarget(host, port, transport, timeout), ""
        except Exception as exc:  # noqa: BLE001 - 降级失败也要可见，不当成功
            return None, f"stdlib 直发失败（{type(exc).__name__}: {exc}）"
    proto = socket.IPPROTO_UDP if str(transport).lower() == "udp" else socket.IPPROTO_TCP
    connection = None
    note = ""
    attempts = (
        {"host": host, "port": port, "proto": proto, "recv_timeout": timeout},
        {"host": host, "port": port, "proto": proto},
        {"host": host, "port": port},
    )
    for kwargs in attempts:
        try:
            connection = boofuzz.SocketConnection(**kwargs)
            break
        except TypeError as exc:
            note = f"SocketConnection 不接受 {sorted(kwargs)}（{exc}）"
        except Exception as exc:  # noqa: BLE001
            note = f"SocketConnection 构造失败（{type(exc).__name__}: {exc}）"
            break
    if connection is None:
        return None, note
    if note:
        logger.warning(
            "[ProtocolFuzz] %s:%d/%s 连接层降级：%s ⇒ 使用 %s（可见性留痕，不是静默退化）",
            host, port, transport, note,
            "带 proto + recv_timeout 的形态" if kwargs is attempts[0] else (
                "带 proto 的形态" if kwargs is attempts[1] else "最简 host/port 形态"),
        )
    try:
        return boofuzz.Target(connection=connection, name=f"protocol_fuzz_{host}_{port}"), note
    except Exception as exc:  # noqa: BLE001
        return None, f"Target 构造失败（{type(exc).__name__}: {exc}）"


def _as_bytes(value: Any) -> bytes:
    """boofuzz 各版本 `Target.send` 的返回值可能是 `bytes` / `str` / `None`。"""
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    try:
        return str(value).encode("latin-1", "replace")
    except Exception:  # noqa: BLE001
        return b""


def _digest(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()[:16]


def _preview(data: bytes, limit: int = 64) -> str:
    return data[:limit].hex() + (f"...(+{len(data) - limit}B)" if len(data) > limit else "")


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value or "").strip().lower() in {"1", "true", "yes", "on", "enabled"}


class ProtocolFuzzEngine(BaseEngine):
    """受控协议 fuzzing（`boofuzz`，**默认关**；白名单 + 预算双重约束）。"""

    name = "protocol_fuzz"
    description = "Opt-in protocol fuzzing (boofuzz): pre-built malformed datagrams, allowlist + request budget gated"
    danger = "guarded"
    priority_params: List[str] = []
    max_payloads = 0
    requires_artifact = False

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        # This engine's gates all come from explicit kwargs (read on the spot by `scan`), not dependent on instance state.
        super().__init__(*args, **kwargs)

    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    async def check(self, url, param, normal_resp, parsed_query, session, **kwargs) -> Optional[Dict]:
        """协议 fuzzing 没有"单参数注入"语义 ⇒ 不参与参数级检查。"""
        return None

    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    @staticmethod
    def _enabled(kwargs: Dict[str, Any]) -> Tuple[bool, str]:
        """是否被显式开启。**默认关**（`FUZZ_DEFAULT_ENABLED = False`）。"""
        for key in ("fuzz_enabled", "enable_fuzz", "protocol_fuzz", "fuzz"):
            if key in kwargs:
                return _truthy(kwargs.get(key)), f"kwargs[{key}]"
        for key in ("enable_protocol_fuzz", "fuzz_default_enabled"):
            if key in kwargs:
                return _truthy(kwargs.get(key)), f"kwargs[{key}]"
        return FUZZ_DEFAULT_ENABLED, "默认（FUZZ_DEFAULT_ENABLED=False）"

    @staticmethod
    def _allowlist(kwargs: Dict[str, Any]) -> Tuple[List[Any], str]:
        """取白名单：显式 `fuzz_allowlist` 优先，否则用调度层的 `authorities`。

        `authorities` 是 `_scan_authorized_hosts` 给的**用户显式指定目标**
        （`phases_executor.py:170-206`）——语义上正是"白名单"，且与 `ad_enum` 同源。
        """
        for key in ("fuzz_allowlist", "fuzz_targets", "allowlist", "authorities"):
            value = kwargs.get(key)
            if value:
                if isinstance(value, (str, bytes)):
                    value = [value if isinstance(value, str) else value.decode("utf-8", "replace")]
                if isinstance(value, Iterable):
                    return list(value), f"kwargs[{key}]"
        return [], "未提供"

    @staticmethod
    def _select_protocols(kwargs: Dict[str, Any]) -> Tuple[List[ProtocolSpec], List[str]]:
        """选协议；返回 `(选中列表, 被拒列表[(name, 原因)])`。

        显式点名的协议若不存在 ⇒ 记进被拒列表（可见），**不静默回退到别的协议**——
        "我要 fuzz Modbus"落成"我去 fuzz 了 DNS"是本项目最典型的语义漂移。
        """
        raw = kwargs.get("fuzz_protocols") or kwargs.get("protocols")
        wanted = [str(x).strip().lower() for x in raw] if raw else list(_PROTOCOLS)
        selected: List[ProtocolSpec] = []
        rejected: List[str] = []
        for name in wanted:
            if name in _PROTOCOLS:
                selected.append(_PROTOCOLS[name])
            elif name in EXCLUDED_PROTOCOLS:
                rejected.append(f"{name}（按设计排除：{EXCLUDED_PROTOCOLS[name]}）")
            else:
                rejected.append(f"{name}（未知协议名，勿猜：本引擎只实现 {', '.join(sorted(_PROTOCOLS))}）")
        uniq: List[ProtocolSpec] = []
        seen: set = set()
        for spec in selected:
            if spec.name in seen:
                continue
            seen.add(spec.name)
            uniq.append(spec)
        return uniq, rejected

    def _record_not_run(self, target: str, reason: str, status: str = "blocked") -> None:
        """把"没跑"落到覆盖率账本（照 `ad_enum_engine.py:536-543` 的形态）。

        ⚠️ 已知副作用：调度层 `_execute_global_scan` 在 `scan` 正常返回后仍会记一条
        `record_run(findings=0)`（`phases_executor.py:2238-2244`）⇒ 账本里会出现
        "BLOCKED + RAN(0)" 两行。修它要改调度层（不在本任务写入范围），故在此显式留痕。
        """
        try:
            from vulnclaw.core.coverage import get_coverage_ledger

            ledger = get_coverage_ledger(target=str(target))
            if status == "failed":
                ledger.record_failed(str(target), self.name, reason)
            else:
                ledger.record_blocked(str(target), self.name, reason)
        except Exception:  # noqa: BLE001 - If the ledger is unavailable, it should not affect the main scanning process.
            logger.debug("[ProtocolFuzz] coverage ledger unavailable", exc_info=True)

    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        started = time.monotonic()

        enabled, enabled_src = self._enabled(kwargs)
        if not enabled:
            reason = f"协议 fuzzing 未显式开启（来源：{enabled_src}）"
            logger.warning(
                "[ProtocolFuzz] fuzzing **未执行**（未开启）: %s —— 0 个畸形请求发出；"
                "**未执行不等于无风险**，需要本能力请显式开启并配白名单",
                reason,
            )
            self._record_not_run(target, reason)
            return []

        allowlist, allow_src = self._allowlist(kwargs)
        parsed_allow = _parse_allowlist(allowlist)
        if not allowlist or not parsed_allow:
            reason = (
                "未提供可解析的目标白名单（空白名单一律拒绝，无回环豁免）"
                if allowlist else "白名单为空（fail-closed，绝不放行）"
            )
            logger.warning(
                "[ProtocolFuzz] refusing: %s（来源 %s）⇒ fuzzing **未执行**；"
                "**未执行不等于无风险**", reason, allow_src,
            )
            self._record_not_run(target, reason)
            return []

        specs, rejected = self._select_protocols(kwargs)
        for item in rejected:
            logger.warning("[ProtocolFuzz] 跳过协议 %s", item)
        if not specs:
            reason = "没有可用的 fuzz 协议（点名全被拒或为空）"
            logger.warning(
                "[ProtocolFuzz] %s ⇒ fuzzing **未执行**；**未执行不等于无风险**", reason
            )
            self._record_not_run(target, reason)
            return []

        budget, budget_note = _resolve_budget(
            kwargs.get("max_requests", kwargs.get("fuzz_max_requests", MAX_REQUESTS))
        )
        if budget_note:
            logger.warning("[ProtocolFuzz] %s", budget_note)

        try:
            timeout = float(kwargs.get("fuzz_timeout", REQUEST_TIMEOUT) or REQUEST_TIMEOUT)
        except (TypeError, ValueError):
            timeout = REQUEST_TIMEOUT
            logger.warning(
                "[ProtocolFuzz] fuzz_timeout=%r 非法 ⇒ 回落默认值 %.1fs",
                kwargs.get("fuzz_timeout"), REQUEST_TIMEOUT,
            )
        timeout = max(0.5, min(timeout, 30.0))

        # Normalize by protocol + authorization. ⚠️ If normalization fails/unauthorized, **this protocol will not run**, but other protocols continue.
        allowed: List[Tuple[ProtocolSpec, str, int]] = []
        for spec in specs:
            host, port = _resolve_fuzz_target(target, spec)
            if not host:
                logger.warning(
                    "[ProtocolFuzz] %s：target=%r 归一不出 host ⇒ 该协议 fuzzing **未执行**"
                    "（不是「无风险」）", spec.name, target,
                )
                self._record_not_run(target, f"{spec.name}: unresolvable target")
                continue
            if not _target_allowed(host, allowlist):
                logger.warning(
                    "[ProtocolFuzz] refusing %s:%d/%s（%s）—— 不在显式白名单（无回环豁免）"
                    "⇒ 该协议 fuzzing **未执行**；**未执行不等于无风险**",
                    host, port, spec.transport, spec.name,
                )
                self._record_not_run(target, f"{spec.name}: not in explicit allowlist")
                continue
            allowed.append((spec, host, port))

        if not allowed:
            reason = "所有协议都未通过授权/归一检查"
            logger.warning(
                "[ProtocolFuzz] %s ⇒ fuzzing **未执行**；**未执行不等于无风险**", reason
            )
            self._record_not_run(target, reason)
            return []

        # ---- Tools are only touched after authorization is passed (unauthorized targets should not trigger any dependency preparation) ----
        boofuzz, load_err = _load_boofuzz()
        if boofuzz is None:
            # boofuzz 缺席 ⇒ 降级 stdlib socket 直发（_StdlibTarget）：出网语义等价
            # （真实 socket、不伪造源地址），闸门/预算/差分判据全部不变；降级必须
            # warning 留痕（静默降级无痕迹 = 本项目头号缺陷族）。
            logger.warning(
                "[ProtocolFuzz] boofuzz 不可用（%s）⇒ 降级 stdlib socket 直发；"
                "闸门/预算/判据不变，不伪造源地址",
                load_err,
            )

        plan: List[Tuple[FuzzCase, bool]] = []  # (case, is_baseline)
        truncated = 0
        for spec, host, port in allowed:
            cases = _expand_cases(spec, host, port)
            if not cases:
                continue
            # The baseline message must be placed **outside** the budget: it is the reference for differential criteria, not a single variation.
            # But the log wording is the same ⇒ Violation of the §6 'timeout ≠ no vulnerability' policy).
            try:
                baseline = _baseline_case(spec, host, port)
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "[ProtocolFuzz] %s:%d/%s 基线报文构造失败（%s）⇒ fuzzing **未执行**，"
                    "不等于无风险", host, port, spec.transport, exc,
                )
                self._record_not_run(
                    target, f"{spec.name}: baseline build failed", status="failed"
                )
                continue
            plan.append((baseline, True))
            for case in cases:
                if budget.try_take(1):
                    plan.append((case, False))
                else:
                    truncated += 1
        if truncated:
            logger.warning(
                "[ProtocolFuzz] 语料 %d 条超出请求预算 %d 条 ⇒ **只发前 %d 条**，"
                "其余 %d 条未发送 ⇒ 本轮覆盖率是**部分覆盖，不是完整覆盖**",
                budget.requested + truncated, budget.limit, budget.requested, truncated,
            )

        findings: List[Dict] = []
        if not plan:
            logger.warning(
                "[ProtocolFuzz] 语料为空 ⇒ fuzzing **未执行**；**未执行不等于无风险**"
            )
            self._record_not_run(target, "empty corpus", status="failed")
            return []

        logger.info(
            "[ProtocolFuzz] 开始：协议 %s ｜ 用例 %d 条（基线 %d）｜ 预算 %d ｜ 超时 %.1fs ｜ "
            "白名单 %d 条（%s）",
            ", ".join(f"{s.name}/{s.transport}:{p}" for s, _, p in allowed),
            len(plan), sum(1 for _, b in plan if b), budget.limit, timeout, len(parsed_allow),
            allow_src,
        )

        for spec, host, port in allowed:
            subset = [item for item in plan if item[0].protocol == spec.name]
            if not subset:
                continue
            outcome = await self._fuzz_one_protocol(
                boofuzz, spec, host, port, subset, timeout, budget
            )
            findings.extend(outcome)
            if len(findings) >= MAX_FINDINGS:
                logger.warning(
                    "[ProtocolFuzz] 命中 %d 条 ≥ MAX_FINDINGS=%d ⇒ 后续发现被**截断**"
                    "（本轮不是完整结果集）", len(findings), MAX_FINDINGS,
                )
                findings = findings[:MAX_FINDINGS]
                break

        elapsed = round(time.monotonic() - started, 3)
        if findings:
            logger.info(
                "[ProtocolFuzz] 已完成 %s：实际发出 %d 个畸形请求，用时 %.1fs，观察到 %d 条异常"
                "（每条都需人工复核：畸形报文下的异常响应**不等于**已确认漏洞）",
                ", ".join(s.name for s, _, _ in allowed), budget.sent, elapsed, len(findings),
            )
        else:
            logger.info(
                "[ProtocolFuzz] 已完成 %s：实际发出 %d 个畸形请求，用时 %.1fs，"
                "**未观察到异常响应**（仅代表这些用例没触发异常，**不是**「该协议无漏洞」）",
                ", ".join(s.name for s, _, _ in allowed), budget.sent, elapsed,
            )
        return findings

    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    async def _fuzz_one_protocol(
        self,
        boofuzz: Any,
        spec: ProtocolSpec,
        host: str,
        port: int,
        subset: List[Tuple[FuzzCase, bool]],
        timeout: float,
        budget: "RequestBudget",
    ) -> List[Dict]:
        findings: List[Dict] = []
        target_handle, note = _open_transport(boofuzz, host, port, spec.transport, timeout)
        if target_handle is None:
            logger.warning(
                "[ProtocolFuzz] %s:%d/%s 无法建立 boofuzz 连接（%s）⇒ fuzzing **未执行**，"
                "不等于无风险", host, port, spec.transport, note,
            )
            self._record_not_run(host, f"{spec.name}: transport unavailable ({note})", status="failed")
            return findings

        loop = asyncio.get_running_loop()
        baseline_case = next((c for c, is_base in subset if is_base), None)
        baseline_ok = False
        baseline_len = 0

        try:
            def _send(case: FuzzCase) -> Tuple[str, bytes, str]:
                """同步发送（在线程里跑）。返回 `(outcome, 响应, 错误文本)`。

                `budget.commit` 放在**真正进 socket 之前**：发包抛异常也算"发出去了"，
                否则"实际发出 N 条"会漏算异常那些，报告与日志对不上账。
                """
                budget.commit(1)
                try:
                    resp = target_handle.send(case.data)
                except Exception as exc:  # noqa: BLE001 - Protocol layer exceptions are the signals we want
                    return "error", b"", f"{type(exc).__name__}: {exc}"
                body = _as_bytes(resp)
                return ("responded" if body else "no_response"), body, ""

            if baseline_case is not None:
                outcome, body, err = await loop.run_in_executor(None, _send, baseline_case)
                budget.commit(-1)
                if outcome == "responded":
                    baseline_ok = True
                    baseline_len = len(body)
                    logger.info(
                        "[ProtocolFuzz] %s 基线 %s:%d/%s 有响应（%d 字节）⇒ 开始差分",
                        spec.name, host, port, spec.transport, baseline_len,
                    )
                else:
                    logger.warning(
                        "[ProtocolFuzz] %s 基线 %s:%d/%s %s%s ⇒ fuzzing **未执行**"
                        "（目标不可达 / 未监听该协议端口 / 报文被丢弃）——"
                        "**未执行不等于无风险**，本轮 **0 个畸形请求发出**",
                        spec.name, host, port, spec.transport,
                        "无响应" if outcome == "no_response" else "异常",
                        f"（{err}）" if err else "",
                    )
                    self._record_not_run(
                        host, f"{spec.name}: baseline {outcome}", status="failed"
                    )
                    return findings

            for case, is_baseline in subset:
                if is_baseline:
                    continue
                outcome, body, err = await loop.run_in_executor(None, _send, case)
                if outcome == "responded":
                    continue
                findings.append(
                    self._finding(
                        spec, case, outcome=outcome, error=err,
                        baseline_ok=baseline_ok, baseline_len=baseline_len,
                        response_len=len(body),
                    )
                )
        finally:
            for closer in ("close", "disconnect"):
                fn = getattr(target_handle, closer, None)
                if callable(fn):
                    try:
                        fn()
                    except Exception:  # noqa: BLE001 - Connection failure does not affect the conclusion.
                        logger.debug("[ProtocolFuzz] target %s() failed", closer, exc_info=True)
                    break
        return findings

    # ------------------------------------------------------------------
    # finding construction (evidence must be real fields, no ambiguity allowed)
    # ------------------------------------------------------------------
    @staticmethod
    def _finding(
        spec: ProtocolSpec,
        case: FuzzCase,
        *,
        outcome: str,
        error: str,
        baseline_ok: bool,
        baseline_len: int,
        response_len: int,
    ) -> Dict:
        url = f"{spec.name}://{case.host}:{case.port}/"
        if outcome == "error":
            kind, severity = "protocol_fuzz_connection_error", "Medium"
            verdict = (
                f"发送畸形请求时连接被异常打断（{error}）；基线同端口有响应"
                f"（{baseline_len} 字节）⇒ **疑似解析崩溃/连接重置**，需人工复核"
            )
        elif outcome == "no_response":
            kind, severity = "protocol_fuzz_no_response", "Low"
            verdict = (
                "发送畸形请求后目标**无响应**（超时）；基线同端口有响应"
                f"（{baseline_len} 字节）⇒ 疑似触发挂起/丢弃路径。"
                "⚠️ **无响应不等于已确认漏洞**，也可能只是该报文无对应响应，务必人工复核"
            )
        else:  # pragma: no cover - Caller only passes the first two types
            kind, severity = "protocol_fuzz_anomaly", "Info"
            verdict = "未知结果类型，需人工复核"

        evidence = (
            f"协议={spec.name}({spec.label}) 端口={case.port} 传输={spec.transport}；"
            f"变异字段={case.field} 变异={case.mutation}；"
            f"载荷 {len(case.data)} 字节 sha1={_digest(case.data)} 前缀={_preview(case.data)}；"
            f"基线响应 {baseline_len} 字节、本例响应 {response_len} 字节；{verdict}"
        )
        return {
            "url": url,
            "method": "FUZZ",
            "type": kind,
            "parameter": f"{spec.name}:{case.port}:{case.field}",
            "severity": severity,
            "confidence": "Low",
            "evidence": evidence[:_EVIDENCE_LIMIT],
            "fuzz_protocol": spec.name,
            "fuzz_transport": spec.transport,
            "fuzz_port": case.port,
            "fuzz_field": case.field,
            "fuzz_mutation": case.mutation,
            "fuzz_payload_len": len(case.data),
            "fuzz_payload_sha1": _digest(case.data),
            "fuzz_payload_preview": _preview(case.data),
            "fuzz_baseline_responded": bool(baseline_ok),
            "fuzz_outcome": outcome,
            "fuzz_error": error[:200],
        }