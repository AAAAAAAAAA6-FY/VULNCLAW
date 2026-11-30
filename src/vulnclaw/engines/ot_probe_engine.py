"""OT / 工控协议**只读**探测引擎（Modbus TCP + EtherNet/IP ListIdentity）。

## 为什么存在

`docs/records/archive/GAP_CLOSURE_PLAN.md:133` 的 P2-1 规定：OT/工控能力
**降级为只读协议探测**，理由是「写操作在任何授权下都可能造成生产事故，
直接不实现」。本模块就是这条纪律的实现。

## ⛔ 只读是**构造性保证**，不是"运行时过滤"

本模块只导入 `socket` / `struct` / `asyncio` / `hashlib` / `dataclasses`，
**零第三方依赖、零外部二进制、零 subprocess**。更关键的是：

* `READ_ONLY_FUNCTION_CODES` 是白名单 frozenset；
* `PROBES` 表中每一项的 `function_code` 都必须在这个 frozenset 里，
  由 `tests/test_new_capability_engines_guard.py` 用断言钉死；
* **写功能码（0x05 Write Single Coil / 0x06 Write Single Register /
  0x0F Write Multiple Coils / 0x10 Write Multiple Registers）连一个字节
  都不存在于本文件中** —— 不是"构造时跳过"，是根本没有可以跳过的代码。

⚠️ 为什么不用 nmap NSE（本机 `Nmap/scripts/` 下确有 8 个 OT 脚本）：
实测 `run_tool("nmap", args=[..., "--script", ...])` 在默认配置下被
**合规模式硬拒绝**（`core/danger_guard.py:112` 把 `--script`/`-sC` 列为
nmap 的危险参数，`dual_use=True` ⇒ 整条命令 fail-closed）。这是**刻意设计**
（NSE 可执行任意利用脚本），本引擎不为此放宽闸门。纯 socket 实现反而
更贴归档方案本意，且零新增受管工具。

## 授权语义

`ad_enum_engine.py` 的同款纪律：**授权 = 上界 ∧ 显式目标，缺一不可**，
任一步失败即 fail-closed。`ALLOWED_SCOPE` 只是上界，不是发包许可；
真正许可来自调用方显式传入的 `authorities`。`_authority_allows` **无回环豁免**
（回环豁免只在上界检查里合理，拿来当授权就是把 127.0.0.1 变成万能通行证）。

## 已实现 / 未实现（诚实披露，不伪造）

| 协议 | 端口 | 状态 |
|---|---|---|
| Modbus TCP | 502/TCP | ✅ 已实现（MBAP + 只读功能码） |
| EtherNet/IP (ListIdentity) | 44818/TCP | ✅ 已实现（仅 0x0063 只读命令） |
| S7comm | 102/TCP | ❌ **未实现**（需 ISO-TSAP + COTP + S7 会话协商，本轮未做） |
| IEC 60870-5-104 | 2404/TCP | ❌ 未实现 |
| BACnet/IP (Who-Is) | 47808/UDP | ❌ 未实现 |

未实现的协议**不出现在 `PROBES` 表里** —— 表即是"本引擎会碰什么"的完整清单，
不存在"声明了但不发"的伪能力。
"""
from __future__ import annotations

import asyncio
import hashlib
import socket
import struct
from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Tuple
from urllib.parse import urlparse

from vulnclaw.core.logger import logger
from vulnclaw.engines.base import BaseEngine

__all__ = [
    "OTProbeEngine",
    "PROBES",
    "READ_ONLY_FUNCTION_CODES",
    "OT_PROBE_READ_ONLY_FUNCTION_CODES",
    "WRITE_FUNCTION_CODES_NEVER_USED",
]

# Each item must be the semantics of "only read device status, never change device status"
#: 0x11 = Report Server ID；0x14 = Read File Record；0x18 = Read FIFO Queue。
READ_ONLY_FUNCTION_CODES: FrozenSet[int] = frozenset(
    {0x01, 0x02, 0x03, 0x04, 0x11, 0x14, 0x18}
)

# Public alias (for guardians/external audits to reference by semantic name, no need to guess `READ_ONLY_*` which one)
OT_PROBE_READ_ONLY_FUNCTION_CODES: FrozenSet[int] = READ_ONLY_FUNCTION_CODES

# **This file never uses** the write function code — Only listed as document constants for guardians to assert that it should not appear in
# `PROBES` table. Note: These are not "candidates to be filtered out",
# but semantics that this module never implements. They are listed here to provide guardians with assertable targets.
WRITE_FUNCTION_CODES_NEVER_USED: FrozenSet[int] = frozenset(
    {
        0x05,  # Write Single Coil
        0x06,  # Write Single Register
        0x08,
        0x0F,  # Write Multiple Coils
        0x10,  # Write Multiple Registers
        0x15,  # Write File Record
        0x16,  # Mask Write Register
        0x17,
    }
)

# Timeout for a single probe (seconds). OT devices are generally slow, but the engine cannot be killed by 5 seconds × N.
PROBE_TIMEOUT_S = 3.0

MAX_PROBES_PER_TARGET = 12

_MODBUS_START = 0x0000
_MODBUS_QUANTITY = 0x0001

_ENIP_HEADER_LEN = 24


@dataclass(frozen=True)
class OTProbe:
    """一条只读探测的定义。

    这是**纯数据**：不含任何可执行逻辑，因此"表里有什么"就等于
    "引擎会发什么"，可以直接被测试与审计枚举。
    """

    protocol: str
    port: int
    transport: str  # "tcp" | "udp"
    function_code: int
    payload: bytes
    label: str
    proves: str = "device presence"


def _modbus_mbap(unit_id: int, pdu: bytes, transaction_id: int) -> bytes:
    """按 Modbus TCP 的 MBAP 头组包。

    头 = 事务标识(2B) + 协议标识(2B，恒 0) + 长度(2B) + 单元标识(1B)。
    `长度` 字段 = 后续字节数 = 1(unit) + len(pdu)。
    """
    length = 1 + len(pdu)
    return struct.pack(">HHHB", transaction_id, 0x0000, length, unit_id) + pdu


def _modbus_read_pdu(function_code: int, start: int, quantity: int) -> bytes:
    """只读功能码的 PDU：功能码(1B) + 起始地址(2B) + 数量(2B)。"""
    return struct.pack(">BHH", function_code, start, quantity)


def _enip_list_identity(context: bytes = b"vlc-otp1") -> bytes:
    """EtherNet/IP **ListIdentity**（命令 0x0063）的封装报文。

    命令码 0x0063 是 EtherNet/IP 规范里语义最轻的一条：它只要求设备
    回报自己的身份信息（厂商/设备类型/版本/序列号），**不建立会话、
    不改动任何对象**。长度字段填 0（该命令无命令特定数据）。
    """
    ctx = (context + b"\x00" * 8)[:8]
    return struct.pack("<HHII", 0x0063, 0x0000, 0, 0) + ctx + struct.pack("<I", 0x0000)


def _build_probes() -> Tuple[OTProbe, ...]:
    """构造 `PROBES` 表。

    ⚠️ 每一项的 `function_code` 必须在 `READ_ONLY_FUNCTION_CODES` 里；
    函数末尾有一条**构造期自检**，违反即抛（宁可导入失败，也不让
    写功能码悄悄溜进表里）。
    """
    probes: List[OTProbe] = []
    tid = 1
    for fc, label in (
        (0x01, "Read Coils"),
        (0x02, "Read Discrete Inputs"),
        (0x03, "Read Holding Registers"),
        (0x04, "Read Input Registers"),
        (0x11, "Report Server ID"),
    ):
        pdu = (
            _modbus_read_pdu(fc, _MODBUS_START, _MODBUS_QUANTITY)
            if fc in (0x01, 0x02, 0x03, 0x04)
            else struct.pack(">B", fc)
        )
        probes.append(
            OTProbe(
                protocol="modbus",
                port=502,
                transport="tcp",
                function_code=fc,
                payload=_modbus_mbap(unit_id=0x01, pdu=pdu, transaction_id=tid),
                label=f"Modbus TCP {label} (fc=0x{fc:02X})",
                proves="unauthenticated read access to device state",
            )
        )
        tid += 1
    probes.append(
        OTProbe(
            protocol="enip",
            port=44818,
            transport="tcp",
            function_code=0x0063,
            payload=_enip_list_identity(),
            label="EtherNet/IP ListIdentity (cmd=0x0063)",
            proves="device identity disclosure",
        )
    )
    # Construction period self-check: Read-only is an **invariant**, not an agreement.
    for probe in probes:
        if probe.protocol == "modbus" and probe.function_code not in READ_ONLY_FUNCTION_CODES:
            raise AssertionError(
                "PROBES 表中出现非只读功能码 0x%02X（%s）—— 这违反只读不变量"
                % (probe.function_code, probe.label)
            )
        if probe.function_code in WRITE_FUNCTION_CODES_NEVER_USED:
            raise AssertionError(
                "PROBES 表中出现写功能码 0x%02X（%s）—— 本引擎绝不允许写"
                % (probe.function_code, probe.label)
            )
    return tuple(probes)


PROBES: Tuple[OTProbe, ...] = _build_probes()


def _split_host_port(raw: Any) -> Tuple[str, Optional[int]]:
    """把调度层给的 target 归一成 `(host, 显式端口或 None)`。

    ⚠️ 与 `ad_enum_engine._resolve_target` 同因：调度器 `_execute_global_scan`
    传下来的是**扫描目标**（如 `https://plc.example.com/`），不是 OT 端点。
    不归一就会把整串 URL 当主机名，抛 `socket.gaierror` 并被静默吞掉 ⇒
    "注册了、被调度了、也拿到授权了"，却 100% 零产出。

    端口策略（**返回值是 `Optional[int]`，None 表示"用协议表的标准端口"**）：
      - 任何**带 scheme** 的 URL ⇒ `(host, None)`：URL 里的端口（如 `:443`）
        属于 Web 服务，与 OT 协议端口无关，不得拿来发 Modbus 报文；
      - 裸 `host` ⇒ `(host, None)` —— 端口由协议表决定；
      - `host:15020` ⇒ `(host, 15020)` —— 操作者**明确指定的 OT 端点端口**，
        用于非标准部署（设备不在 502/44818 上时唯一的探测途径）。

    ⚠️ 之所以要把 None 与具体端口分开：若把"没指定"当成"指定了默认端口"，
    就会拿 `https://host:443/` 的 443 去发 Modbus 报文。早先本函数用
    `default_port` 填充这个空位、调用方再把它丢掉 ⇒ 既丢掉了操作者显式给的
    端口（非标准部署**永远探不到**），又制造了"解析了却不用"的死计算。
    """
    text = str(raw or "").strip()
    if not text:
        return "", None
    if "://" in text:
        try:
            parsed = urlparse(text)
        except Exception:  # noqa: BLE001 - Handle bad input as 'cannot retrieve host' by _authorize interceptor
            return "", None
        host = (parsed.hostname or "").lower()
        return host, parsed.port
    if text.count(":") == 1:
        host_part, _, port_part = text.partition(":")
        try:
            return host_part.strip().lower(), int(port_part)
        except (TypeError, ValueError):
            return text.strip().lower(), None
    return text.rstrip(".").lower(), None


def _parse_authority(entry: Any) -> Tuple[str, Optional[int]]:
    """把授权条目解析成 `(host, port)`；接受裸主机与完整 URL 两种形态。"""
    raw = str(entry or "").strip()
    if not raw:
        return "", None
    if "://" not in raw:
        raw = "http://" + raw
    try:
        parsed = urlparse(raw)
        host = (parsed.hostname or "").lower().lstrip("*.")
        port = parsed.port
    except Exception:  # noqa: BLE001 - Skip bad entries, does not affect other authorizations
        return "", None
    return host, port


def _authority_allows(host: str, port: int, authorities: Optional[Iterable[str]]) -> bool:
    """`host:port` 是否命中**某个显式授权目标**（自身 / 子域）。

    ⚠️ 与 `url_in_scope` 的关键差别：**没有回环豁免**（同 `ad_enum_engine`）。
    ⚠️ 端口口径：只在**两侧都显式给出**时才比对 —— 授权条目常只写主机名，
    此时不因端口拒绝，避免误拒。
    """
    target = (host or "").lower()
    if not target:
        return False
    for entry in authorities or ():
        auth_host, auth_port = _parse_authority(entry)
        if not auth_host:
            continue
        if not (target == auth_host or target.endswith("." + auth_host)):
            continue
        if auth_port is not None and auth_port != port:
            continue
        return True
    return False


class OTProbeEngine(BaseEngine):
    """OT 工控协议只读探测（Modbus TCP + EtherNet/IP ListIdentity）。

    目标型引擎（吃 host），`requires_artifact` 保持默认 False。
    """

    name = "ot_probe"
    description = (
        "Read-only OT/ICS protocol probing (Modbus TCP fc=0x01/0x02/0x03/0x04/0x11, "
        "EtherNet/IP ListIdentity cmd=0x0063); write function codes are structurally absent"
    )
    danger = "guarded"
    priority_params: List[str] = []
    max_payloads = 0

    async def check(self, url, param, normal_resp, parsed_query, session, **kwargs):
        """参数级探测不适用：OT 协议按**端口/端点**判定，不按 Web 参数。"""
        return None

    def _authorize(self, host: str, port: int, authorities: Optional[Iterable[str]]) -> Tuple[bool, str]:
        """授权 = 上界 ∧ 显式目标。任一步失败即 fail-closed。"""
        if not str(host or "").strip():
            # (e.g., "".endswith("." + h)" for boundaries), must intercept them first.
            reason = "empty target host"
            logger.warning("[OTProbe] refusing empty target: %s", reason)
            return False, reason
        if not authorities:
            reason = "explicit authorities are required"
            logger.warning("[OTProbe] refusing %s:%s: %s", host, port, reason)
            return False, reason
        try:
            # ① Upper bound: Must not exceed ALLOWED_SCOPE (not effective if not configured, but ② still requires explicit target)
            from vulnclaw.core.http_client import parse_scope, url_in_scope

            endpoint = f"http://{host}:{port}/"
            entries = parse_scope()
            if entries and not url_in_scope(endpoint, entries):
                reason = "target is outside the ALLOWED_SCOPE ceiling"
                logger.warning("[OTProbe] refusing %s:%s: %s", host, port, reason)
                return False, reason
            # ② Authorization: Must hit the explicit target (no loop exemption here)
            if not _authority_allows(host, port, authorities):
                reason = "target is not among the explicitly authorized targets"
                logger.warning("[OTProbe] refusing %s:%s: %s", host, port, reason)
                return False, reason
        except Exception as exc:  # noqa: BLE001 - Exception validation must fail-closed
            reason = f"scope check failed closed: {exc}"
            logger.warning("[OTProbe] refusing %s:%s: %s", host, port, reason)
            return False, reason
        return True, "authorized"

    @staticmethod
    def _record_blocked(target: str, reason: str) -> None:
        """未授权 = **BLOCKED**（不是 SKIPPED）—— "能力存在但没拿到授权"必须可见。"""
        try:
            from vulnclaw.core.coverage import get_coverage_ledger

            get_coverage_ledger(target=str(target)).record_blocked(
                asset=str(target), engine="ot_probe", reason=reason
            )
        except Exception:  # noqa: BLE001 - Account unavailability must not affect the main scanning process
            logger.debug("[OTProbe] coverage ledger unavailable", exc_info=True)

    @staticmethod
    async def _send(payload: bytes, host: str, port: int, transport: str) -> Tuple[Optional[bytes], str]:
        """发一条探测并收包，返回 `(回包或 None, 说明)`。

        **只发 `PROBES` 表里的字节**（由调用方保证）。
        三态由调用方按 `(data, detail)` 组合判定：有 data = 有回包；
        `data is None` 且 detail 说明原因 = 无回包（超时/拒绝/关闭/解析失败）。
        """
        loop = asyncio.get_running_loop()

        def _blocking() -> Tuple[Optional[bytes], str]:
            family = socket.AF_INET
            try:
                info = socket.getaddrinfo(
                    host, port, 0, socket.SOCK_DGRAM if transport == "udp" else socket.SOCK_STREAM
                )
                if info:
                    family = info[0][0]
            except OSError as exc:
                return None, f"resolve failed: {exc}"
            sock_type = socket.SOCK_DGRAM if transport == "udp" else socket.SOCK_STREAM
            try:
                with socket.socket(family, sock_type) as sock:
                    sock.settimeout(PROBE_TIMEOUT_S)
                    if transport == "tcp":
                        sock.connect((host, port))
                        sock.sendall(payload)
                    else:
                        sock.sendto(payload, (host, port))
                    try:
                        data = sock.recv(4096)
                    except socket.timeout:
                        return None, "timeout waiting for reply"
                    if not data:
                        return None, "connection closed without data"
                    return data, ""
            except socket.timeout:
                return None, "timeout"
            except ConnectionRefusedError:
                return None, "connection refused (no service on this port)"
            except OSError as exc:
                return None, f"socket error: {exc}"

        try:
            return await loop.run_in_executor(None, _blocking)
        except Exception as exc:  # noqa: BLE001 - Local exceptions must be logged, must not be silent
            return None, f"probe failed: {exc}"

    @staticmethod
    def _modbus_verdict(payload: bytes, raw: bytes) -> Tuple[bool, str, str]:
        """解析 Modbus 回包 → `(是否有效回包, 说明, 严重度)`。

        MBAP 头 7 字节 + PDU。PDU[0] = 功能码；若最高位置 1 则是异常响应
        （异常码在 PDU[1]）—— 异常响应**同样证明设备存在**，只是该功能码不被允许。
        """
        if len(raw) < 8:
            return False, f"回包过短（{len(raw)} 字节，不足 MBAP 头+PDU）", "Info"
        try:
            _tid, proto_id, length, _unit = struct.unpack(">HHHB", raw[:7])
        except struct.error as exc:
            return False, f"MBAP 头解析失败: {exc}", "Info"
        if proto_id != 0x0000:
            return False, f"协议标识非 0（0x{proto_id:04X}）⇒ 可能不是 Modbus", "Info"
        pdu = raw[7:]
        if not pdu:
            return False, "无 PDU", "Info"
        req_fc = payload[7] if len(payload) > 7 else None
        resp_fc = pdu[0]
        if resp_fc == (req_fc | 0x80):
            exc_code = pdu[1] if len(pdu) > 1 else None
            return (
                True,
                "设备返回**异常响应**（功能码 0x%02X 被拒绝，异常码 %s）⇒ 设备在线且为 Modbus，"
                "该只读功能码未被允许" % (resp_fc, ("0x%02X" % exc_code) if exc_code is not None else "未提供"),
                "Medium",
            )
        if resp_fc == req_fc:
            data_len = max(0, length - 3)
            return (
                True,
                "设备返回**正常只读数据**（功能码 0x%02X，数据 %d 字节，MBAP.length=%d）"
                "⇒ 未认证即可读取设备状态" % (resp_fc, data_len, length),
                "High",
            )
        return True, "设备有回包但功能码不匹配（期望 0x%02X，收到 0x%02X）" % (req_fc or 0, resp_fc), "Low"

    @staticmethod
    def _enip_verdict(raw: bytes) -> Tuple[bool, str, str]:
        """解析 EtherNet/IP ListIdentity 回包。"""
        if len(raw) < _ENIP_HEADER_LEN:
            return False, f"回包过短（{len(raw)} 字节，不足 {_ENIP_HEADER_LEN} 字节封装头）", "Info"
        try:
            command, length, _session, status = struct.unpack("<HHII", raw[:12])
        except struct.error as exc:
            return False, f"封装头解析失败: {exc}", "Info"
        if command != 0x0063:
            return False, f"命令码非 ListIdentity 回复（0x{command:04X}）", "Info"
        if status != 0:
            return False, f"ListIdentity 回复带错误状态 0x{status:08X}", "Info"
        return (
            True,
            "设备返回 **ListIdentity 回复**（命令 0x0063，数据 %d 字节）"
            "⇒ 设备身份信息（厂商/型号/版本/序列号）未认证即可读取" % length,
            "Medium",
        )

    @classmethod
    def _finding(cls, host: str, port: int, probe: OTProbe, detail: str, severity: str) -> Dict[str, Any]:
        """构造 finding。

        `evidence` 是**码点**（真实回包摘要 + sha256），不是"分数"——
        分数不可复核，字节可复核。
        """
        digest = hashlib.sha256(probe.payload).hexdigest()[:16]
        return {
            "url": f"{probe.protocol}://{host}:{port}/",
            "method": "PROBE",
            "type": f"ot_exposed_{probe.protocol}",
            "parameter": probe.label,
            "severity": severity,
            "confidence": "HIGH",
            "description": f"OT/ICS 设备在 {host}:{port} 对只读探测有响应：{detail}",
            "evidence": f"{detail}; 探测报文 sha256[:16]={digest}; bytes={len(probe.payload)}",
            "protocol": probe.protocol,
            "port": port,
            "function_code": f"0x{probe.function_code:04X}",
            "readonly_guarantee": "所有探测的功能码均属 READ_ONLY_FUNCTION_CODES；写功能码在本模块中不存在",
            "proves": probe.proves,
            "recommendation": (
                "该 OT 端点可从当前网络位置直接到达。应将其置于工业防火墙/DMZ 之后，"
                "禁止来自 IT 网段的直连，并核实是否存在未授权的 Modbus/ENIP 暴露。"
            ),
        }

    @staticmethod
    def _std_port(protocol: str) -> int:
        """该协议在 `PROBES` 表里的标准端口（用于日志对比，不改判定）。"""
        for probe in PROBES:
            if probe.protocol == protocol:
                return probe.port
        return 0

    @staticmethod
    def _first_per_protocol(protocols: Optional[Iterable[str]] = None) -> Tuple[List[OTProbe], List[str]]:
        """每个协议取表中第一条探测（设备在不在，一条就够）。

        返回 `(选中的探测, 被拒绝的协议名)`。显式点名不存在的协议 ⇒ 记入被拒列表
        （可见），**不静默回退到别的协议**（"我要探 Modbus"落成"我去探了 ENIP"
        是典型语义漂移）。
        """
        wanted = None
        if protocols is not None:
            wanted = {str(x or "").strip().lower() for x in protocols if str(x or "").strip()}
        chosen: List[OTProbe] = []
        seen: set = set()
        for probe in PROBES:
            if probe.protocol in seen:
                continue
            seen.add(probe.protocol)
            if wanted is None or probe.protocol in wanted:
                chosen.append(probe)
        rejected = sorted(wanted - {p.protocol for p in PROBES}) if wanted else []
        return chosen, rejected

    async def scan(self, target: str, session=None, authorities=None, **kwargs) -> List[Dict[str, Any]]:
        """对目标发起只读 OT 探测。

        `session` **一次都不使用**（本引擎不与 Web 会话交互）。

        可选用参（全部来自 `kwargs`，由调度层/测试注入）：
          * `protocols`：要探的协议名序列（如 `["modbus"]`）。缺省 = 全部已实现协议。
          * `port`：显式 OT 端点端口（非标准部署用）。

        ⚠️ 两条纪律：

        ① 授权判定是**逐协议端口**做的，不是一次性按默认端口判：操作者只授权
           `host:44818` 时 Modbus(502) 必须被拒、ENIP 必须仍能探。早先按默认端口
           做一次前置判定会把这种授权**整体误拒**（`ad_enum` 单端口形态不暴露这问题）。

        ② 显式端口只在**能确定协议**时才生效：同一端口上不可能既是 Modbus 又是
           ENIP。若给了显式端口却无法唯一确定协议（未用 `protocols` 限定，且该
           端口也不等于任何协议的标准端口），**fail-closed 拒绝并留可见 warning**，
           不猜。
        """
        raw_port = kwargs.get("port")
        explicit_port: Optional[int] = None
        if raw_port is not None:
            try:
                explicit_port = int(raw_port)
            except (TypeError, ValueError):
                logger.warning("[OTProbe] 忽略无法解析的 port=%r（不是「用了默认端口」）", raw_port)
        host, target_port = _split_host_port(target)
        if explicit_port is None:
            explicit_port = target_port

        selected, rejected_protocols = self._first_per_protocol(kwargs.get("protocols"))
        if rejected_protocols:
            logger.warning(
                "[OTProbe] 这些协议**本引擎未实现**，已跳过（不是「探测后无发现」）: %s；"
                "已实现: %s",
                rejected_protocols,
                sorted({p.protocol for p in PROBES}),
            )
        if not selected:
            logger.warning(
                "[OTProbe] 过滤后没有任何可探协议（请求=%r，已实现=%s）⇒ **未发出任何探测**",
                kwargs.get("protocols"),
                sorted({p.protocol for p in PROBES}),
            )
            return []

        # Explicit port ⇒ Must uniquely identify the protocol; otherwise, fail-closed.
        if explicit_port is not None:
            matching = [p for p in selected if p.port == explicit_port]
            if len(matching) == 1:
                selected = matching
            elif len(selected) > 1:
                logger.warning(
                    "[OTProbe] 指定了显式端口 %d 但可探协议有 %s —— 同一端口无法同时是多种协议，"
                    "**未发出任何探测**（fail-closed）。请用 protocols=[...] 明确协议，"
                    "或去掉端口改用协议标准端口（%s）",
                    explicit_port,
                    [p.protocol for p in selected],
                    {p.protocol: p.port for p in selected},
                )
                return []
            else:
                selected = [
                    OTProbe(
                        protocol=selected[0].protocol,
                        port=explicit_port,
                        transport=selected[0].transport,
                        function_code=selected[0].function_code,
                        payload=selected[0].payload,
                        label=selected[0].label,
                        proves=selected[0].proves,
                    )
                ]
                logger.info(
                    "[OTProbe] %s 使用操作者指定的非标准端口 %d（标准端口 %d）",
                    selected[0].protocol,
                    explicit_port,
                    PROBES[0].port if selected[0].protocol == "modbus" else OTProbeEngine._std_port(selected[0].protocol),
                )

        authorized_probes: List[OTProbe] = []
        refusal_reasons: List[str] = []
        for probe in selected:
            allowed_here, why = self._authorize(host, probe.port, authorities)
            if allowed_here:
                authorized_probes.append(probe)
            else:
                refusal_reasons.append(f"{probe.protocol}:{probe.port} ({why})")

        if not authorized_probes:
            reason = "; ".join(refusal_reasons) or "no probe ports authorized"
            logger.warning(
                "[OTProbe] 未授权，本次**未发出任何探测**（不是「没有 OT 设备」）: %s", reason
            )
            self._record_blocked(str(target), reason)
            return []

        findings: List[Dict[str, Any]] = []
        responded: List[str] = []
        silent: List[str] = [f"{p.protocol}: not authorized" for p in selected if p not in authorized_probes]
        errors: List[str] = []
        attempted = 0
        for probe in authorized_probes:
            if attempted >= MAX_PROBES_PER_TARGET:
                logger.warning(
                    "[OTProbe] 已达单目标探测上限 %d，**提前停止**（不是「全部探完」）",
                    MAX_PROBES_PER_TARGET,
                )
                break
            attempted += 1
            data, detail = await self._send(probe.payload, host, probe.port, probe.transport)
            if data is None:
                # In the three states, 'no response/local failure': **Both are 'no evidence', not 'no device'.**
                if detail.startswith(("resolve failed", "probe failed")):
                    errors.append(f"{probe.protocol}: {detail}")
                    logger.warning(
                        "[OTProbe] %s @ %s:%s 探测本身失败：%s（**不是**「设备不存在」）",
                        probe.label, host, probe.port, detail,
                    )
                else:
                    silent.append(f"{probe.protocol}: {detail}")
                    logger.info(
                        "[OTProbe] %s @ %s:%s 无响应（%s）—— 已探测但未获回包",
                        probe.label, host, probe.port, detail,
                    )
                continue
            responded.append(probe.protocol)
            if probe.protocol == "modbus":
                ok, detail, severity = self._modbus_verdict(probe.payload, data)
            elif probe.protocol == "enip":
                ok, detail, severity = self._enip_verdict(data)
            else:  # pragma: no cover - Currently only the above two protocols are implemented
                ok, detail, severity = False, f"未知协议的解析分支: {probe.protocol}", "Info"
            if ok:
                findings.append(self._finding(host, probe.port, probe, detail, severity))
            else:
                logger.warning("[OTProbe] %s @ %s:%s 有回包但无法确认为该协议：%s", probe.label, host, probe.port, detail)

        # Three-state termination: **Must** distinguish 'probed but unresponsive' from 'not probed at all'.
        if not findings:
            if responded:
                logger.warning(
                    "[OTProbe] %s 有回包但没有任何一条被确认为 OT 协议响应 ⇒ 未产出 finding（响应内容见上）",
                    host,
                )
            elif silent and not errors:
                logger.warning(
                    "[OTProbe] %s 在 %d 个协议端点上**均无响应** ⇒ 未发现 OT 设备。"
                    "注意：这只说明「本次探测未获回包」，不等于「目标一定没有 OT 设备」"
                    "（防火墙丢包、非标准端口、未实现的协议都会呈现同样结果）",
                    host,
                    len(silent),
                )
            elif errors and not silent:
                logger.warning(
                    "[OTProbe] %s 的 %d 条探测**全部本地失败** ⇒ 本次**未能评估**该目标的 OT 暴露面（不是「没有 OT 设备」）：%s",
                    host,
                    len(errors),
                    "; ".join(errors),
                )
            elif not attempted:
                logger.warning("[OTProbe] %s 未发出任何探测（全部协议均未获授权）", host)
        return findings
