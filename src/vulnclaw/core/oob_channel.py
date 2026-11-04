# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/oob_channel.py  (Z2.1)
"""
统一 OOB（Out-of-Band）带外通道客户端。

背景：0day/复杂漏洞的「盲打」判定需要可靠的带外回调证据。框架引擎（log4shell/
fastjson/struts2 等）此前只做带内回显判定，目标不回显就漏检。本模块把这些引擎
统一接入外带通道，提供：

  - token 申请：为每次注入生成唯一随机 token，可拼接成 OOB 地址
  - 通道分配：interactsh（DNS+HTTP）为主，dnslog.cn（HTTP）为备，selfhost
    （自托管 HTTP+LDAP，无公网依赖）为末位兜底，均不可用返回 None
  - 回调查询：按 token 过滤，返回匹配的交互记录
  - 盲打判定：wait_for_interaction() 轮询直到出现该 token 的 DNS/HTTP 回调

设计原则（低误报）：
  - 只认「注册过的真实带外域名」发来的回调，绝不使用假域名（fake oast 域名会堵死降级链）。
  - 交互须精确匹配本次 token 才判定命中，避免历史/串台回调解读。
  - 纯本地驱动，interactsh-client 缺失时静默降级，不抛异常。

通道一览（provider 参数）：
  auto       interactsh → webhook → dnslog → selfhost（selfhost 仅本地/私网目标，见 _selfhost_loop_active）
  interactsh 强制 interactsh（需要 client 二进制 + 可达服务端）
  webhook    强制 webhook.site 公网回连（无域名、URL 型；本环境唯一可达通道，见 _OOB_WEBHOOK_ENABLED）
  dnslog     强制 dnslog.cn（公网第三方，仅 DNS 型）
  selfhost   强制自托管 OOB 服务器：本机监听器提供 HTTP 与 LDAP/TCP 两型回调，
             不依赖公网 VPS、不依赖 interactsh-server 二进制。安全默认只绑
             127.0.0.1（显式配置 OOB_SELFHOST_HOST 才可对外），详见下方边界说明。
"""
import asyncio
import atexit
import json
import os
import re
import secrets
import tempfile
import threading
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.tool_registry import run_tool, load_tool_config, resolve_tool_path

# 缓存已申请的域名，避免同一 agent 反复申请
_DOMAIN_CACHE: Dict[str, str] = {}

# interactsh-client v1.3.x：会话文件缓存（域名 -> 会话文件），跨调用轮询复用
_INTERACTSH_SESSION: Dict[str, str] = {}

# interactsh 默认公共服务器后缀，用于从 payload/session/输出里揪出注册域名
_OAST_DOMAIN_RE = re.compile(
    r"([a-zA-Z0-9_-]{3,63}(?:\.[a-zA-Z0-9_-]+)*\."
    r"oast\.(?:pro|live|site|online|fun|me))"
)

# A1.2：自部署 interactsh server 作为第二主通道。
# 设置 OOB_INTERACTSH_SERVER（如 https://oob.example.com）后，所有 interactsh
# 注册/轮询均走该私有服务，摆脱公共 oast.me 的限流与单点故障；未设置则用公共服务器。
_OOB_INTERACTSH_SERVER = (os.environ.get("OOB_INTERACTSH_SERVER") or "").strip()

# P6-5：自托管 OOB（provider="selfhost"）对外配置。
# 默认只绑 127.0.0.1（仅本机/私网目标回连）。显式设置 OOB_SELFHOST_HOST
# （可为 IP 或域名，如 "192.168.1.100" / "oob.example.com"）后：
#   - 监听器绑定 0.0.0.0（对外可回连）；
#   - 回调基址 use 配置的 host，供外部目标回连。
# 安全语义：不设置 = 只信本机回环，杜绝公网任意源打到监听器写假命中。
_OOB_SELFHOST_HOST = (os.environ.get("OOB_SELFHOST_HOST") or "").strip()

# 部署期绑定地址（与「回连基址」解耦）：真实部署里监听器常常必须绑到某个
# **具体可达网卡**（如内网演练机的 192.168.1.100），而回连基址另由
# OOB_SELFHOST_HOST 指定（域名 / 公网 IP）。未设置时沿用既有的安全默认
# 127.0.0.1 —— 即"不配置 = 只绑回环"，行为与本次改动前逐字节一致。
_OOB_BIND_HOST = (os.environ.get("OOB_BIND_HOST") or "").strip()
# 通配符地址能"绑"但不能"回连"：回连基址必须落到具体地址上。
_OOB_WILDCARD_HOSTS = ("0.0.0.0", "::", "*")

# P6-6（2026-09-21）：webhook.site 公网回连通道（provider="webhook"）。
# 为什么加（本环境实测）：dnslog.cn **TCP 超时**、interactsh 公共 API **DNS 不可解析**、
# 外部 OAST 服务（oastify.com / oast.pro）**TCP 通但 TLS 被重置** ⇒ 原 auto 链
# （interactsh→dnslog→selfhost）在本机**全断**，连续 6 次零回调还被当成"目标外发被封禁"。
# 而 webhook.site 的 token 申请/记录查询 API 从本机**可达（实测 0.59s）**，且它是公网服务、
# **目标能回连** ⇒ "目标回连 + 我们查记录"闭环成立（自测已验：回连记录含来源 IP/UA）。
# 语义：该通道**无域名**，只有 URL（https://webhook.site/<uuid>/<token>），故 dns_label 返回 None。
# 开关：OOB_WEBHOOK_ENABLE=0 可关闭（默认开）。
_OOB_WEBHOOK_BASE = (os.environ.get("OOB_WEBHOOK_BASE") or "https://webhook.site").strip().rstrip("/")
_OOB_WEBHOOK_ENABLED = str(os.environ.get("OOB_WEBHOOK_ENABLE", "1")).strip().lower() not in (
    "0", "false", "no", "off")


def _selfhost_callback_base() -> Tuple[str, str]:
    """selfhost 通道绑定与回连地址 (bind_host, callback_host)。

    显式配置 OOB_SELFHOST_HOST → 监听所有接口 + 回调基址用配置 host；
    未配置 → 仅绑 127.0.0.1（安全默认，外部目标回连不到）。

    OOB_BIND_HOST 只覆盖**绑定**地址（部署期决定监听哪张网卡），不覆盖回连
    基址：回连地址必须是对目标真实可达的地址，二者不是一回事。未配置时
    绑定地址保持 127.0.0.1（安全默认不变）。
    """
    if _OOB_SELFHOST_HOST:
        return _OOB_BIND_HOST or "0.0.0.0", _OOB_SELFHOST_HOST
    return _OOB_BIND_HOST or "127.0.0.1", "127.0.0.1"


def validate_interactsh_server(server: Optional[str] = None) -> Dict[str, object]:
    """Validate the configured interactsh endpoint without making a network call.

    This is deliberately only a syntax/safety check.  A valid URL does not prove
    that an interactsh deployment is reachable or that callbacks will arrive.
    """
    from urllib.parse import urlsplit

    value = (server if server is not None else os.environ.get(
        "OOB_INTERACTSH_SERVER", "")).strip()
    if not value:
        return {"configured": False, "valid": True, "server": "", "error": ""}
    parsed = urlsplit(value)
    error = ""
    if parsed.scheme not in ("http", "https"):
        error = "must use http:// or https://"
    elif not parsed.hostname:
        error = "missing hostname"
    elif parsed.username or parsed.password:
        error = "credentials are not allowed"
    elif parsed.query or parsed.fragment:
        error = "query strings and fragments are not allowed"
    elif parsed.path not in ("", "/"):
        error = "path component is not supported"
    return {
        "configured": True,
        "valid": not error,
        "server": value,
        "error": error,
    }


def get_oob_diagnostics() -> Dict[str, object]:
    """Return offline OOB readiness information; never contacts an OOB service."""
    config = validate_interactsh_server()
    client = resolve_tool_path("interactsh-client")
    return {
        **config,
        "provider": "interactsh",
        "client_available": bool(client),
        "client_path": client or "",
        "network_checked": False,
        "callback_verified": False,
        # 自托管通道（provider="selfhost"）：只报"本进程内是否已就绪"，
        # 不代表目标真的能回连（那必须靠真实回调验证）。
        "selfhost_enabled": is_selfhost_active(),
        "selfhost_authorities": selfhost_authorities(),
        # 部署期绑定地址诊断：bind_host 是监听器实际绑定的接口（默认回环），
        # callback_host 是注入 payload 里给目标回连的地址——两者可以不相等。
        "bind_host": _selfhost_callback_base()[0],
        "callback_host": _selfhost_callback_base()[1],
        "bind_host_configured": bool(_OOB_BIND_HOST),
    }

# A1.3：支持的带外回调协议（LDAP/RMI/SMB/SMTP + 既有 DNS/HTTP）
_OOB_PROTOCOLS = ("ldap", "rmi", "smb", "smtp", "dns", "http", "https")


# ----------------------------------------------------------
# 本地 OOB 回环（reproduced 闭环，2026-09-14）
# ----------------------------------------------------------
# 场景：目标是本机/私网（自建靶场/内网演练）时，目标能回连 127.0.0.1——
# 本地监听器让"盲 SSRF / 盲命令注入"等 OOB 声明从"恒 0"变成可闭环证伪。
# 仅 HTTP 型回调（payload 形如 http://127.0.0.1:PORT/{token}）；外部目标回连
# 不到本机 → 调用方必须先用 maybe_enable_local_oob_for_target 判断来源。
class LocalOOBListener:
    """本机 HTTP 回调监听器：请求路径逐行写入 hits 文件，供 oracle 轮询。"""

    def __init__(self, hits_file: str, host: str = "127.0.0.1"):
        self.hits_file = hits_file
        self.host = host
        self.port = 0
        self._srv = None

    def start(self) -> int:
        import http.server
        hits = self.hits_file

        class _H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                try:
                    with open(hits, "a", encoding="utf-8") as fh:
                        fh.write(self.path + "\n")
                except OSError:
                    pass
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                try:
                    self.wfile.write(b"ok")
                except OSError:
                    pass

            def log_message(self, *args):
                return

        self._srv = http.server.ThreadingHTTPServer((self.host, 0), _H)
        self.port = int(self._srv.server_address[1])
        threading.Thread(target=self._srv.serve_forever, daemon=True).start()
        return self.port

    def stop(self) -> None:
        try:
            if self._srv is not None:
                self._srv.shutdown()
                self._srv.server_close()
        except Exception:  # noqa: BLE001
            pass


class LocalLDAPListener:
    """本机 LDAP/TCP 回调监听器（2026-09-15）：JNDI 型盲打回连闭环。

    Log4Shell / Fastjson 的 jndi:ldap://127.0.0.1:PORT/{token} 注入后，目标侧
    JNDI 解析会以原始 TCP 回连该端口并携带 token。监听器把连接首包（含 token）
    逐行写入与 HTTP 监听器共用的 hits 文件，`_oob_token_seen` 子串匹配即可闭环
    ——无需完整 LDAP 协议解码（低误报铁律：只有"目标真回连了本机端口"才算实锤）。
    """

    def __init__(self, hits_file: str, host: str = "127.0.0.1"):
        self.hits_file = hits_file
        self.host = host
        self.port = 0
        self._srv = None

    def start(self) -> int:
        import socketserver
        hits = self.hits_file

        class _H(socketserver.BaseRequestHandler):
            def handle(self):  # noqa: D401
                # JNDI LDAP 回连时序：首包是匿名 bind（不含 token），随后才是携带
                # 搜索 DN=token 的 search 请求。只读首包会漏 token → 累积读取至
                # 短窗口结束或连接关闭，把整段会话文本写入 hits 供子串匹配。
                import socket as _socket
                chunks = []
                try:
                    self.request.settimeout(0.6)
                    deadline = time.monotonic() + 1.5
                    while time.monotonic() < deadline and sum(len(c) for c in chunks) < 4096:
                        try:
                            data = self.request.recv(1024)
                        except _socket.timeout:
                            break
                        if not data:
                            break
                        chunks.append(data)
                except OSError:
                    pass
                try:
                    raw = b"".join(chunks)
                    line = raw.decode("utf-8", errors="replace").strip()
                    if line:
                        with open(hits, "a", encoding="utf-8") as fh:
                            fh.write("ldap " + line[:800] + "\n")
                except OSError:
                    pass
                finally:
                    try:
                        self.request.close()
                    except OSError:
                        pass

        self._srv = socketserver.ThreadingTCPServer((self.host, 0), _H)
        self.port = int(self._srv.server_address[1])
        threading.Thread(target=self._srv.serve_forever, daemon=True).start()
        return self.port

    def stop(self) -> None:
        try:
            if self._srv is not None:
                self._srv.shutdown()
                self._srv.server_close()
        except Exception:  # noqa: BLE001
            pass


_LOCAL_LISTENER: Optional["LocalOOBListener"] = None
_LOCAL_LDAP_LISTENER: Optional["LocalLDAPListener"] = None
_LOCAL_HITS_FILE: str = ""
_LOCAL_LDAP_BASE: str = ""
# selfhost 回调去重：同一 (token, 协议) 只入库一次。hits 文件行被每轮 poll
# 重读、且 OOBInteraction 时间戳按生成时刻填充——若走全键去重，时间漂移会让
# 同一条回调重复入库。一次注入只对应一个 token 一个协议，按 (token, proto)
# 收敛不丢失证据，且天然兼容同进程多次 poll / 多实例共享同一 hits 文件。
_SELFHOST_HIT_KEYS: set = set()


def _oob_tmp_dir() -> str:
    """OOB 运行时临时目录（_runtime_cache/tmp），并确保其存在。

    必须显式传给 tempfile.mkstemp(dir=...)：不传 dir 时 tempfile 走
    tempfile.gettempdir()，而本机 %TEMP% 对 Python 子进程不可写，tempfile 会
    **回退到 CWD**（= 仓库根），于是每次启动本地监听都在仓库根留下一个
    oob_hits_*.txt —— 这正是 tests/test_layout_guard.py:71 的仓库整洁守卫所
    拦截的残留。此处不依赖 vulnclaw.config.settings 的进程级 tempfile.tempdir
    副作用（导入顺序不保证），显式定位仓库根下的运行时目录。
    """
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))))
    path = os.path.join(root, "_runtime_cache", "tmp")
    try:
        os.makedirs(path, exist_ok=True)
    except OSError:
        return ""
    return path


def enable_local_oob() -> Optional[str]:
    """启动本地 OOB 监听并写入 settings.oob_base_url / oob_hits_file。

    幂等：重复调用复用同一监听器。返回 base_url（如 http://127.0.0.1:54321）。
    LDAP 监听器与 HTTP 共享 hits 文件；JNDI 盲打地址通过 `local_oob_ldap_base()`
    获取，外部目标回连不到本机 → 调用方必须先用 maybe_enable_local_oob_for_target
    判断来源（与 HTTP 回环同一约束）。
    """
    global _LOCAL_LISTENER, _LOCAL_LDAP_LISTENER, _LOCAL_HITS_FILE, _LOCAL_LDAP_BASE
    try:
        from vulnclaw.config import settings as _st
        _bind, _cb = _selfhost_callback_base()
        if _LOCAL_LISTENER is None:
            # dir= 显式指向运行时目录：绝不落到仓库根（见 _oob_tmp_dir 说明）。
            fd, hits = tempfile.mkstemp(
                prefix="oob_hits_", suffix=".txt", dir=_oob_tmp_dir() or None,
            )
            os.close(fd)
            _LOCAL_LISTENER = LocalOOBListener(hits, host=_bind)
            _LOCAL_LISTENER.start()
            _LOCAL_HITS_FILE = hits
        if _LOCAL_LDAP_LISTENER is None:
            _LOCAL_LDAP_LISTENER = LocalLDAPListener(_LOCAL_HITS_FILE, host=_bind)
            _LOCAL_LDAP_LISTENER.start()
            _LOCAL_LDAP_BASE = f"ldap://{_cb}:{_LOCAL_LDAP_LISTENER.port}"
        base = f"http://{_cb}:{_LOCAL_LISTENER.port}"
        _st.oob_base_url = base
        _st.oob_hits_file = _LOCAL_HITS_FILE
        # 端点身份表：把真实监听成功的 authority 持久化，供**跨进程**判据使用
        # （见 register_scanner_own_endpoint 的"为什么需要持久化"）。
        try:
            if _LOCAL_LISTENER.port:
                register_scanner_own_endpoint(f"{_cb}:{_LOCAL_LISTENER.port}", kind="oob_http")
            if _LOCAL_LDAP_LISTENER is not None and _LOCAL_LDAP_LISTENER.port:
                register_scanner_own_endpoint(f"{_cb}:{_LOCAL_LDAP_LISTENER.port}", kind="oob_ldap")
        except Exception as _re:  # noqa: BLE001 - 登记失败不得影响监听器可用性
            logger.debug(f"[OOB] 端点身份登记异常: {_re}")
        return base
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"[OOB] 本地监听启动失败: {exc}")
        return None


def local_oob_ldap_base() -> str:
    """本地 LDAP 回环基址（如 ldap://127.0.0.1:54322）；未启用返回空串。"""
    return _LOCAL_LDAP_BASE


def local_oob_token_seen(token: str) -> bool:
    """本地回环命中判定：hits 文件逐行子串匹配 token（HTTP 路径 / LDAP 会话）。

    本地监听器把回调路径/会话文本逐行写入 settings.oob_hits_file；
    token 为随机 hex（≥8 字符），子串匹配无串台风险。
    """
    token = (token or "").strip().lower()
    if not token:
        return False
    try:
        from vulnclaw.config import settings as _st
        hits = str(getattr(_st, "oob_hits_file", "") or "").strip()
    except Exception:  # noqa: BLE001
        return False
    if not hits:
        return False
    try:
        with open(hits, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                if token in line.lower():
                    return True
    except OSError:
        pass
    return False


def is_selfhost_active() -> bool:
    """selfhost 通道（provider="selfhost"）是否已在本进程内就绪。

    只报"本进程内是否已启用监听器"，**不代表目标真的能回连**（那必须靠
    真实回调验证）。
    """
    return _LOCAL_LISTENER is not None and _LOCAL_LDAP_LISTENER is not None


def selfhost_authorities() -> List[str]:
    """selfhost 监听器的回调 authority 列表（供诊断/证据标注）。

    返回形如 ["127.0.0.1:54321", "127.0.0.1:54322"]（HTTP 端口、LDAP 端口）；
    未启用返回空列表。
    """
    authorities: List[str] = []
    if _LOCAL_LISTENER is not None and _LOCAL_LISTENER.port:
        authorities.append(f"{_selfhost_callback_base()[1]}:{_LOCAL_LISTENER.port}")
    if _LOCAL_LDAP_LISTENER is not None and _LOCAL_LDAP_LISTENER.port:
        authorities.append(f"{_selfhost_callback_base()[1]}:{_LOCAL_LDAP_LISTENER.port}")
    return authorities


# ----------------------------------------------------------
# 端点身份表：**跨进程持久化**的"这是扫描器自己"登记簿
# ----------------------------------------------------------
# 为什么需要持久化：`selfhost_authorities()` 只能看**本进程**的监听器。而
# `chain_proof.classify_endpoint_role()` 的调用点可能在不同进程（报告后处理、
# 独立复核、离线重算），此时 `_LOCAL_LISTENER is None` ⇒ 把自己的 OOB 端口
# 误判成"目标内网服务"。实测 2 条 SSRF 误报的 payload 正是
# `http://127.0.0.1:62314/sr.../`（上一轮进程的 OOB 端口）。
# 落盘到 _runtime_cache/audit/ 的 append-only 台账，读取时取并集。
_SCANNER_OWN_LEDGER = "scanner_own_endpoints.jsonl"


def _scanner_own_ledger_path() -> str:
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))))
    return os.path.join(root, "_runtime_cache", "audit", _SCANNER_OWN_LEDGER)


def register_scanner_own_endpoint(authority: str, *, kind: str = "oob") -> bool:
    """把一条 authority 登记进持久化端点身份表（幂等，append-only）。

    只登记**本进程真实监听成功**的端口 —— 绝不接受调用方凭空传入的地址，
    否则这张表会变成"想排除谁就排除谁"的后门。
    """
    a = str(authority or "").strip().lower()
    if not a or ":" not in a:
        return False
    path = _scanner_own_ledger_path()
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if a in persisted_scanner_own_endpoints():
            return True
        rec = {"authority": a, "kind": str(kind or "oob"),
               "pid": os.getpid(), "at": datetime.now(timezone.utc).isoformat()}
        with open(path, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        return True
    except Exception as exc:  # noqa: BLE001 - 登记失败不得阻断监听器启动
        logger.debug(f"[OOB] 端点身份登记失败: {exc}")
        return False


def persisted_scanner_own_endpoints() -> List[str]:
    """读回持久化端点身份表（去重、保序）。缺失/畸形行一律跳过。"""
    path = _scanner_own_ledger_path()
    seen: List[str] = []
    try:
        if not os.path.isfile(path):
            return []
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except Exception:  # noqa: BLE001 - 单行坏数据不影响其它行
                    continue
                a = str((rec or {}).get("authority") or "").strip().lower()
                if a and a not in seen:
                    seen.append(a)
    except Exception as exc:  # noqa: BLE001 - 端点身份表读坏时回落空表，不阻断扫描
        logger.debug(f"[OOB] 端点身份表读取失败: {exc}")
        return []
    return seen


def all_scanner_own_endpoints() -> List[str]:
    """本进程监听器 ∪ 持久化登记表（判据层统一入口）。"""
    out: List[str] = []
    for a in list(selfhost_authorities()) + list(persisted_scanner_own_endpoints()):
        s = str(a or "").strip().lower()
        if s and s not in out:
            out.append(s)
    return out


async def wait_local_oob(token: str, timeout: int = 12) -> bool:
    """本地回环轮询等待：token 出现在 hits 文件即命中（零网络、纯本机）。"""
    deadline = time.monotonic() + max(1, timeout)
    while time.monotonic() < deadline:
        if local_oob_token_seen(token):
            return True
        await asyncio.sleep(0.5)
    return False


def local_oob_channel(token: str) -> str:
    """返回本地回环命中通道：'ldap'（TCP/JNDI 会话）/'http'（HTTP 路径）/''（未命中）。"""
    token = (token or "").strip().lower()
    if not token:
        return ""
    try:
        from vulnclaw.config import settings as _st
        hits = str(getattr(_st, "oob_hits_file", "") or "").strip()
    except Exception:  # noqa: BLE001
        return ""
    if not hits:
        return ""
    try:
        with open(hits, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                if token not in line.lower():
                    continue
                return "ldap" if line.lstrip().lower().startswith("ldap") else "http"
    except OSError:
        pass
    return ""


def disable_local_oob() -> None:
    """停止本地 OOB 监听（hits 文件保留供事后审计）。"""
    global _LOCAL_LISTENER, _LOCAL_LDAP_LISTENER, _LOCAL_LDAP_BASE
    try:
        if _LOCAL_LDAP_LISTENER is not None:
            _LOCAL_LDAP_LISTENER.stop()
    except Exception:  # noqa: BLE001
        pass
    _LOCAL_LDAP_LISTENER = None
    _LOCAL_LDAP_BASE = ""
    try:
        if _LOCAL_LISTENER is not None:
            _LOCAL_LISTENER.stop()
    except Exception:  # noqa: BLE001
        pass
    _LOCAL_LISTENER = None


def _selfhost_loop_active() -> bool:
    """selfhost 回环是否可用于当前扫描：本机/私网目标已启用本地监听。

    语义：仅当 enable_local_oob() 成功（监听器在跑）时才闭环可用；其中
    OOB_SELFHOST_HOST 显式配置时监听对外，外部目标也能回连；未配置则
    只信本机回环（maybe_enable_local_oob_for_target 已按目标判定）。
    """
    return is_selfhost_active()


def maybe_enable_local_oob_for_target(target: str) -> Optional[str]:
    """目标为本机/私网时启用本地 OOB 回环；否则返回 None（绝不启用）。

    外部目标回连不到 127.0.0.1，启用只会让每个 OOB 声明白等等待秒数。
    唯一例外：显式配置 OOB_SELFHOST_HOST（用户自建 OOB 服务器、监听对外）时，
    外部目标也能回连配置的 host → 允许启用（见 _selfhost_callback_base）。
    """
    try:
        from urllib.parse import urlparse
        h = (urlparse(str(target or "")).hostname or "").lower()
        if not h:
            return None
        _local = h in ("localhost", "::1", "0.0.0.0") or h.startswith("127.")
        if not _local and (h.startswith("10.") or h.startswith("192.168.")):
            _local = True
        if not _local and h.startswith("172."):
            try:
                _local = 16 <= int(h.split(".")[1]) <= 31
            except Exception:  # noqa: BLE001
                _local = False
        if not _local:
            # 外部目标回连不到 127.0.0.1；仅当用户显式配置了对外可达的
            # OOB_SELFHOST_HOST 时才允许启用，否则绝不启用。
            if not _OOB_SELFHOST_HOST:
                return None
        base = enable_local_oob()
        if base:
            logger.info(f"[OOB] 本地目标 → 启用本地 OOB 回环: {base}")
        return base
    except Exception:  # noqa: BLE001
        return None

# A1.4：OOB 回调证据链审计（进程内持久化 + 去重）
# 满足「token→interaction 落库，支持跨轮次复核、去重与事后审计」——
# 在单次扫描进程内累积全部回调，按 (token,protocol,time,from,raw) 去重，
# 供引擎/verify/报告侧事后审计，避免重复计数与串台误读。进程级单例，无需新建文件。
# 内存审计链封顶（P3-13，2026-09-15）：回调已逐条落盘 JSONL
# （_append_oob_evidence_jsonl），**磁盘是审计完整性的真源**；内存只保留最近
# N 条，防长时间扫大网时无界增长（不改审计语义，证据一条不丢）。
_OOB_AUDIT_MAX = 10000
_OOB_AUDIT: List["OOBInteraction"] = []
_OOB_AUDIT_SEEN: set = set()


# ----------------------------------------------------------
# P0：OOB 熔断器（通道级 + 目标级两层）
# ----------------------------------------------------------
# 问题：目标无出网能力 / 外发域被封禁（403）时，引擎仍逐个等待带外回调
# （framework 引擎 oob_wait=12s、wait_for_interaction 默认 15s，且每次
# poll 内部再挂 6s），大量任务空等占满 worker——实测一次 attack 阶段
# 545s 仅产出 2 个 finding，355 个任务被超时清空。
# 策略：
#   通道级：域名申请失败后短期熔断，避免每个引擎重复走 8s 注册流程；
#   目标级：连续 N 次「已注入 payload 但零回调」→ 判定外发被封禁，
#           后续跳过等待（返回空），把时间还给确定性检测。
# 熔断只影响"等待"，不写 finding、不断言漏洞——低误报铁律不变。
_OOB_CHANNEL_DOWN_UNTIL: float = 0.0      # 通道熔断截止（monotonic 秒）
_OOB_CHANNEL_DOWN_TTL: float = 300.0      # 通道熔断时长（秒）
_OOB_MISS_STREAK: Dict[str, int] = {}     # target -> 连续零回调次数
_OOB_HIT_COUNT: Dict[str, int] = {}       # target -> 历史回调命中次数
_OOB_MISS_THRESHOLD: int = 6              # 连续零回调触发阈值
_OOB_GLOBAL_TARGET = "*"                  # 无目标上下文时的兜底键

# 审计Q：interactsh 通道独立熔断。
# 国内网络常常连不上 oast 公共服务器，注册必然超时；而 request_domain 每次都
# 先试 interactsh 再降级 dnslog，等于每次白等 8s——真扫实证单次扫描累计失败
# 394 次 ≈ 空耗 3152s，比 nuclei 超时还狠。故连续失败达阈值即短期熔断。
_ITSH_DOWN_UNTIL: float = 0.0
_ITSH_FAIL_STREAK: int = 0
_ITSH_FAIL_THRESHOLD: int = 2
_ITSH_DOWN_TTL: float = 300.0


def _mark_itsh_failure() -> None:
    """审计Q：interactsh 注册失败累计 → 短期熔断，期间直接走 dnslog。"""
    global _ITSH_FAIL_STREAK, _ITSH_DOWN_UNTIL
    _ITSH_FAIL_STREAK += 1
    if _ITSH_FAIL_STREAK >= _ITSH_FAIL_THRESHOLD and time.monotonic() >= _ITSH_DOWN_UNTIL:
        _ITSH_DOWN_UNTIL = time.monotonic() + _ITSH_DOWN_TTL
        logger.info(
            f"[OOB] interactsh 连续失败 {_ITSH_FAIL_STREAK} 次 → 熔断 "
            f"{_ITSH_DOWN_TTL:.0f}s，期间直接走 dnslog（不再每次白等 8s）"
        )


def mark_channel_down(reason: str = "") -> None:
    """通道级熔断：带外通道不可用，TTL 内不再尝试申请域名。"""
    global _OOB_CHANNEL_DOWN_UNTIL
    _OOB_CHANNEL_DOWN_UNTIL = time.monotonic() + _OOB_CHANNEL_DOWN_TTL
    logger.info(f"[OOB] 通道熔断 {_OOB_CHANNEL_DOWN_TTL:.0f}s（{reason or '通道不可用'}）")


def is_channel_down() -> bool:
    """通道是否处于熔断期（熔断期间 request_domain 直接返回 None）。"""
    return time.monotonic() < _OOB_CHANNEL_DOWN_UNTIL


def channel_down_remaining() -> float:
    """通道熔断剩余秒数（0 = 未熔断）。"""
    return max(0.0, _OOB_CHANNEL_DOWN_UNTIL - time.monotonic())


def record_oob_result(target: str, hit: bool) -> None:
    """记录一次带外探测结果（hit=是否收到回调），驱动目标级熔断。"""
    key = (target or _OOB_GLOBAL_TARGET).strip().lower() or _OOB_GLOBAL_TARGET
    # 工作流8：OOB 命中率指标（hit/miss）
    try:
        from vulnclaw.core_modules.metrics import get_metrics
        get_metrics().inc_oob_event("hit" if hit else "miss")
    except Exception:  # noqa: BLE001 - 指标是增强项
        pass
    if hit:
        _OOB_HIT_COUNT[key] = _OOB_HIT_COUNT.get(key, 0) + 1
        _OOB_MISS_STREAK[key] = 0
        return
    _OOB_MISS_STREAK[key] = _OOB_MISS_STREAK.get(key, 0) + 1
    if _OOB_MISS_STREAK[key] == _OOB_MISS_THRESHOLD:
        logger.info(
            f"[OOB] 目标 {key} 连续 {_OOB_MISS_THRESHOLD} 次零回调 → 判定外发被封禁，"
            f"后续跳过带外等待（不影响确定性检测）"
        )


def is_oob_blocked(target: str) -> bool:
    """目标级熔断：该目标的外发回连是否已被判定为不可达。"""
    if is_channel_down():
        return True
    key = (target or _OOB_GLOBAL_TARGET).strip().lower() or _OOB_GLOBAL_TARGET
    if _OOB_MISS_STREAK.get(key, 0) >= _OOB_MISS_THRESHOLD:
        return True
    # 无目标上下文时以全局键兜底，避免漏判
    return _OOB_MISS_STREAK.get(_OOB_GLOBAL_TARGET, 0) >= _OOB_MISS_THRESHOLD


def oob_state_snapshot() -> Dict:
    """熔断器状态快照（供报告 / 覆盖账本 / 排障使用）。"""
    return {
        "channel_down": is_channel_down(),
        "channel_down_remaining_s": round(channel_down_remaining(), 1),
        "miss_threshold": _OOB_MISS_THRESHOLD,
        "miss_streak": dict(_OOB_MISS_STREAK),
        "hit_count": dict(_OOB_HIT_COUNT),
    }


def target_key_from_url(url: str) -> str:
    """从 URL 提取熔断用的目标键（netloc 小写；解析失败退化为整串小写）。

    粒度取 origin 级别：同一主机的不同路径共享熔断状态，否则每个 URL
    独立计数会导致熔断器永远达不到阈值。
    """
    try:
        from urllib.parse import urlparse
        return (urlparse(str(url or "")).netloc or str(url or "")).strip().lower()
    except Exception:  # noqa: BLE001 - URL 形态异常时按整串兜底
        return str(url or "").strip().lower()


def reset_oob_breaker() -> None:
    """重置 OOB 全部进程级状态（每次扫描开场调用）。

    清除目标级熔断计数、通道熔断、域名/会话缓存，避免跨扫描复用
    失效的 interactsh session 或残留 miss_streak 导致带外验证永久跳过。
    证据链 _OOB_AUDIT 保留（审计不可变原则），仅靠 token 去重防串台。
    """
    _OOB_MISS_STREAK.clear()
    _OOB_HIT_COUNT.clear()
    _DOMAIN_CACHE.clear()
    _INTERACTSH_SESSION.clear()
    _SELFHOST_HIT_KEYS.clear()
    global _OOB_CHANNEL_DOWN_UNTIL
    _OOB_CHANNEL_DOWN_UNTIL = 0.0


@dataclass
class OOBInteraction:
    """一条带外回调交互。"""
    token: str              # 触发方标识（子域名前缀）
    protocol: str           # dns / http / https
    tag: str = ""           # interactsh 返回的事件类型，如 dns / http
    time: str = ""          # 回调时间
    from_addr: str = ""     # 来源 IP（HTTP）
    raw_protocol: str = ""  # 原始协议首行
    extra: Dict = None      # 原始 JSON
    channel: str = ""       # SP14.3-B：解析出的通道 provider（interactsh/dnslog），随证据链传递

    def __post_init__(self):
        if self.extra is None:
            self.extra = {}
        if not self.time:
            self.time = time.strftime("%Y-%m-%d %H:%M:%S")

    def to_dict(self):
        return asdict(self)

    def evidence_view(self, channel: str = "") -> Dict:
        """SP14.3-B：结构化证据视图（接口约定，消费方 = A 线 evidence 组装）。

        返回固定四键，A 侧按 evidence.oob_* 直接展开写入 finding/报告：
          oob_ts      回调时间（ISO 风格字符串）
          oob_channel 通道标识 "provider:protocol"（provider ∈ interactsh/dnslog，
                      未解析时退化为 protocol）
          oob_token   触发回调的唯一 token（串台防护的关键字段）
          oob_detail  人读证据串（协议/来源/原始首行/extra 摘要，截断防膨胀）
        """
        chan = str(channel or "").strip() or self.channel or self.protocol
        return {
            "oob_ts": self.time,
            "oob_channel": f"{chan}:{self.protocol}",
            "oob_token": self.token,
            "oob_detail": self._detail_text(),
        }

    def _detail_text(self, max_chars: int = 200) -> str:
        parts = [f"{self.protocol} 回调", f"time={self.time}"]
        if self.from_addr:
            parts.append(f"from={self.from_addr}")
        if self.raw_protocol:
            parts.append(f"raw={self.raw_protocol}")
        if self.extra:
            try:
                parts.append(f"extra={json.dumps(self.extra, ensure_ascii=False)[:80]}")
            except (TypeError, ValueError):
                pass
        text = " | ".join(p for p in parts if p)
        return text[:max_chars]


def _new_token() -> str:
    """生成唯一 token（小写十六进制，14 位）。"""
    return secrets.token_hex(7)


# ----------------------------------------------------------
# 确定性 token 关联：一次注入 ↔ 一条回调（精确匹配，绝不含糊）
# ----------------------------------------------------------
# 为什么需要：盲打类漏洞（盲 SSRF / 盲 XXE / DNS 重绑定 / 盲 RCE / 盲 SQLi）
# 唯一可采信的证据就是"目标真的回连了带外通道"。要让这条证据站得住，必须能把
# 一条回调**确定性地**还原回产生它的那次注入，否则：
#   (a) 串台——历史回调/其他扫描的回调会被算到本次 finding 头上（假阳性来源）；
#   (b) 伪造——攻击者可控的目标只要把 token 回显在 **HTTP 响应体**里，
#       任何基于"响应里出现 token"的判定都会变成实锤（假阳性来源）。
# 因此两条铁律：
#   1) token 必须不可猜（≥12 位、由 secrets 生成），且一次注入一个；
#   2) 判定必须**精确相等**（大小写归一后 ==），绝不做子串/前缀匹配；且只有
#      通道真实返回的回调对象（OOBInteraction）能参与判定——响应体文本永不参与。
_OOB_INJECTIONS_MAX = 10000
_OOB_TOKEN_MIN_LEN = 12
_OOB_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{12,64}$")
# token → OOBInjection（dict 保序，超出上限时按登记顺序淘汰最旧的一批）
_OOB_INJECTIONS: Dict[str, "OOBInjection"] = {}
_OOB_INJECTIONS_LOCK = threading.Lock()


def _is_unguessable_token(token: str) -> bool:
    """token 强度底线：够长 + 字符集合规（拒绝 "test" / "123" 这类可猜值）。"""
    tok = str(token or "").strip()
    return len(tok) >= _OOB_TOKEN_MIN_LEN and bool(_OOB_TOKEN_RE.match(tok))


def _same_provenance(a: "OOBInjection", b: "OOBInjection") -> bool:
    """两次登记是否指向同一次注入（幂等判据）。"""
    return (
        a.finding_id, a.endpoint, a.parameter, a.payload, a.vuln_type,
    ) == (
        b.finding_id, b.endpoint, b.parameter, b.payload, b.vuln_type,
    )


@dataclass
class OOBInjection:
    """一次带外注入的档案：token → (finding, endpoint, parameter, payload)。

    这是"回调 → 注入点"关联的事实来源。只有不可猜的 token 才能登记；登记后
    该 token 与这次注入一一对应，回调命中即可把对应 finding 判为带外实锤。
    """
    token: str
    finding_id: str = ""
    endpoint: str = ""
    parameter: str = ""
    payload: str = ""
    vuln_type: str = ""
    channel: str = ""
    created_at: float = 0.0

    def __post_init__(self):
        self.token = str(self.token or "").strip().lower()
        if not self.created_at:
            self.created_at = time.time()

    def to_dict(self) -> Dict:
        return asdict(self)


def register_injection(
    token: str = "",
    *,
    finding_id: str = "",
    endpoint: str = "",
    parameter: str = "",
    payload: str = "",
    vuln_type: str = "",
    channel: str = "",
) -> Optional["OOBInjection"]:
    """登记一次注入的 token 及其出处；token 为空时自动生成不可猜 token。

    返回档案对象（`rec.token` 是实际使用的 token，调用方据此拼 payload）；
    不合规或冲突时返回 None（fail-closed：未登记的 token 永远不会被判成实锤）。
    幂等：同 token 重复登记同一次注入返回既有档案；同 token 指向**不同**注入点
    属于关联完整性事故，拒绝登记并告警（宁可漏判，不可错判）。
    """
    tok = str(token or "").strip().lower()
    if not tok:
        tok = _new_token()
    if not _is_unguessable_token(tok):
        logger.debug(f"[OOB] 拒绝登记强度不足的 token（长度/字符集不合规）: {tok[:8]!r}")
        return None
    rec = OOBInjection(
        token=tok,
        finding_id=str(finding_id or ""),
        endpoint=str(endpoint or ""),
        parameter=str(parameter or ""),
        payload=str(payload or ""),
        vuln_type=str(vuln_type or ""),
        channel=str(channel or ""),
    )
    with _OOB_INJECTIONS_LOCK:
        prev = _OOB_INJECTIONS.get(tok)
        if prev is not None:
            if _same_provenance(prev, rec):
                return prev
            logger.warning(f"[OOB] 拒绝 token 复用（同一 token 指向不同注入点）: {tok}")
            return None
        _OOB_INJECTIONS[tok] = rec
        if len(_OOB_INJECTIONS) > _OOB_INJECTIONS_MAX:
            for stale in list(_OOB_INJECTIONS)[: _OOB_INJECTIONS_MAX // 10 or 1]:
                _OOB_INJECTIONS.pop(stale, None)
    return rec


def get_injection(token: str) -> Optional["OOBInjection"]:
    """按 token 精确取回注入档案（大小写归一；未登记返回 None）。"""
    tok = str(token or "").strip().lower()
    if not tok:
        return None
    with _OOB_INJECTIONS_LOCK:
        return _OOB_INJECTIONS.get(tok)


def injections_for_finding(finding_id: str) -> List["OOBInjection"]:
    """取某个 finding 名下的全部注入档案（按登记顺序）。"""
    fid = str(finding_id or "").strip()
    if not fid:
        return []
    with _OOB_INJECTIONS_LOCK:
        return [r for r in _OOB_INJECTIONS.values() if r.finding_id == fid]


def correlate_interaction(it: "OOBInteraction") -> Optional["OOBInjection"]:
    """把一条回调精确关联回它的注入档案；不精确相等一律 None。

    刻意只接受 OOBInteraction（通道回调对象）——HTTP 响应体里的 token 文本不在
    此列，因此"目标把 token 回显在响应里"无法伪造实锤。
    """
    if not isinstance(it, OOBInteraction):
        return None
    return get_injection(str(getattr(it, "token", "") or ""))


def correlate_hits(hits) -> List[Tuple["OOBInteraction", "OOBInjection"]]:
    """批量关联：只保留能精确匹配到已登记注入的回调。"""
    matched: List[Tuple["OOBInteraction", "OOBInjection"]] = []
    for it in hits or []:
        rec = correlate_interaction(it)
        if rec is not None:
            matched.append((it, rec))
    return matched


def reset_injections() -> None:
    """清空注入档案（测试隔离用；回调审计链 _OOB_AUDIT 不受影响）。"""
    with _OOB_INJECTIONS_LOCK:
        _OOB_INJECTIONS.clear()


def injection_count() -> int:
    """当前登记的注入档案数量。"""
    with _OOB_INJECTIONS_LOCK:
        return len(_OOB_INJECTIONS)


def oob_confirm_finding(
    finding: Dict,
    *,
    interactions: Optional[List["OOBInteraction"]] = None,
    token: str = "",
) -> Dict:
    """带外回调实锤：把 finding 标为 OOB 已确认，并附上原始回调证据。

    这是盲打类漏洞的一等确认态写入点——与"启发式命中"的区别在于：必须同时满足
      1) 存在通道真实返回的回调对象（OOBInteraction），**不是**响应体里的文本；
      2) 该回调 token 与已登记的注入档案**精确相等**（exact，非子串/前缀）。
    两者缺一 ⇒ 原样返回 finding 的浅拷贝，**不写任何确认字段**（fail-closed）。
    特别地：`oob_pending` 保持不动——"已注入未回调"必须维持待确认（见
    docs/records/incidents/2026-09-20-oob-pending-not-verified.md）。

    确认时写入的字段（均为下游既有词汇，无新 schema）：
      oob_confirmed=True / oob_success=True / oob_pending=False
      verification_method="oob_engine_confirmed"（core.models 与 finding_schema
        的 OOB 实锤白名单里已有的精确匹配项，无需改 schema）
      oob_evidence={ts,channel,token,detail,...原始回调...}（兼容
        engines.base.attach_oob_evidence 的四键契约，并额外保留原始回调字段）
      oob_injection={token,finding_id,endpoint,parameter,payload,...}（关联证明）

    调用方须已 poll 过通道（或显式传入 `interactions=`）；本函数不发起网络请求。
    """
    f = dict(finding) if isinstance(finding, dict) else {}
    hits: List["OOBInteraction"] = list(interactions or [])
    if not hits:
        want = str(token or f.get("oob_token") or "").strip().lower()
        if want:
            hits = list(get_oob_audit(want) or [])
        else:
            fid = str(f.get("finding_id") or "").strip()
            for rec in injections_for_finding(fid):
                hits.extend(get_oob_audit(rec.token) or [])
    matched = correlate_hits(hits)
    if not matched:
        return f
    it, rec = matched[0]
    chan = str(it.channel or "").strip()
    raw_extra = it.extra if isinstance(it.extra, dict) else {}
    f["oob_confirmed"] = True
    f["oob_pending"] = False
    f["oob_waiting"] = False
    f["oob_success"] = True
    f["oob_token"] = it.token
    f["oob_match"] = "exact_token"
    f["oob_injection"] = rec.to_dict()
    f["blind_repro"] = "confirmed"
    f["verification_method"] = "oob_engine_confirmed"
    f["oob_evidence"] = {
        # engines.base.attach_oob_evidence 的四键契约（ts/channel/token/detail）
        "ts": it.time,
        "channel": f"{chan}:{it.protocol}" if chan else it.protocol,
        "token": it.token,
        "detail": it._detail_text(),
        # 原始回调证据（通道原样字段，未加工）
        "protocol": it.protocol,
        "from_addr": it.from_addr,
        "raw_protocol": it.raw_protocol,
        "callback_time": it.time,
        "callback_count": len(matched),
        "raw": dict(raw_extra),
        # 关联证明：精确 token 匹配（非子串），注入点即 rec
        "match": "exact_token",
        "injection": rec.to_dict(),
    }
    conf = str(f.get("confidence") or "").strip().lower()
    if conf in ("", "info", "unknown", "low", "medium"):
        f["confidence"] = "high"
    if str(f.get("severity") or "").strip().lower() == "medium":
        f["severity"] = "High"
    f["verdict"] = "confirm"
    f["ai_verdict"] = "真实漏洞（OOB 回调已确认）"
    return f


class OOBChannel:
    """统一带外通道。

    用法（引擎内）：
        ch = OOBChannel()
        domain = await ch.request_domain()          # 获取带外根域名
        if not domain: return                      # 通道不可用 → 引擎自行降级/跳过
        token = ch.new_token()
        url = ch.interaction_url(token, "https")    # https://<token>.<domain>
        # ... 把 url 注入 payload ...
        await asyncio.sleep(1)
        if await ch.wait_for_interaction(token, timeout=15):
            # 实锤：收到该 token 的回调
    """

    def __init__(self, provider: str = "auto"):
        """
        provider:
          auto       = 自动选择：interactsh 可用则用它，否则 dnslog，否则 None
          interactsh = 强制 interactsh
          dnslog     = 强制 dnslog.cn
          selfhost   = 强制自托管 OOB：本机监听器提供 HTTP + LDAP/TCP 两型回调，
                       零公网依赖。仅本机/私网目标可回连（默认只绑 127.0.0.1，
                       显式配置 OOB_SELFHOST_HOST 才对外）。
        """
        self.provider = provider
        # 审计N：记录上次轮询是否故障（超时/异常/通道错）。用于区分
        # "我们没问到（轮询失败）"与"目标确实没回连"——前者绝不能累加目标级
        # miss，否则通道故障会被误判成"目标外发被封禁"，在真实目标上会错误地
        # 永久关闭 OOB 检测（真扫实证：interactsh 参数不匹配 → 全部走 dnslog →
        # 连续 6 次零回调 → 误判封禁）。
        self._last_poll_error: Optional[str] = None
        # 审计O：interactsh 常驻订阅进程（2026-10-15 更正：本机 client **支持** -sf；
        # 此处只是不走"重启进程续会话"路线，改用常驻订阅）
        self._itsh_proc = None
        self._itsh_buffer: List[OOBInteraction] = []
        self._itsh_reader_task = None
        self._itsh_payload_file: str = ""
        self._domain: Optional[str] = None
        self._resolved_provider: Optional[str] = None
        self._itsh_session_file: Optional[str] = None
        # webhook.site 通道的 token uuid（无域名概念；回连 URL = <base>/<uuid>/<token>）
        self._wh_uuid: Optional[str] = None

    # ----------------------------------------------------------
    # 域名申请
    # ----------------------------------------------------------
    async def request_domain(self) -> Optional[str]:
        """申请一个带外根域名（线程安全，缓存复用）。

        provider="selfhost" 时返回本机监听器 authority（如 "127.0.0.1:54321"，
        无域名概念）——调用方通过 interaction_url / protocol_callback 拿
        本地回环地址。auto 链末位在本地/私网目标下以 selfhost 兜底。
        """
        if self._domain:
            return self._domain
        # P0 熔断：通道熔断期内不再重复申请（注册本身要 8s，失败会拖死 worker）
        if is_channel_down():
            return None
        if self.provider == "selfhost":
            d = await self._request_selfhost_domain()
            if d:
                self._domain, self._resolved_provider = d, "selfhost"
                return d
            logger.warning("[OOB] selfhost 通道不可用（本机监听器未就绪）。")
            return None
        if self.provider in ("auto", "interactsh"):
            d = await self._request_interactsh_domain()
            if d:
                self._domain, self._resolved_provider = d, "interactsh"
                _DOMAIN_CACHE["interactsh"] = d
                return d
            if self.provider == "interactsh":
                logger.warning("[OOB] interactsh 通道不可用，无降级。")
                return None
        # 见 docs/records/incidents/2026-09-21-oob-provider-order.md —— webhook.site 置于
        #   dnslog 之前：本环境实测 dnslog.cn 超时不可达、webhook 可达；顺序对不可用的通道
        #   **零成本**（各自有自己的失败短路/缓存）。
        if self.provider in ("auto", "webhook"):
            d = await self._request_webhook_domain()
            if d:
                self._domain, self._resolved_provider = d, "webhook"
                return d
            if self.provider == "webhook":
                logger.warning("[OOB] webhook 通道不可用，无降级。")
                return None
        if self.provider in ("auto", "dnslog"):
            d = await self._request_dnslog_domain()
            if d:
                self._domain, self._resolved_provider = d, "dnslog"
                return d
        # auto 末位：selfhost 兜底（仅本机/私网目标监听已启用时可闭环）
        if self.provider == "auto" and _selfhost_loop_active():
            d = await self._request_selfhost_domain()
            if d:
                self._domain, self._resolved_provider = d, "selfhost"
                return d
        logger.warning("[OOB] 所有带外通道均不可用（无 interactsh-client 且 dnslog 失败）。")
        # P0 熔断：全部通道申请失败 → 通道级熔断，避免后续每个引擎各走一遍 8s 注册
        mark_channel_down("所有带外通道申请失败")
        return None

    async def _request_selfhost_domain(self) -> Optional[str]:
        """启用/复用本机监听器作为 selfhost 通道；返回 authority（127.0.0.1:PORT）。

        幂等：监听器已在跑则直接复用。返回 ``host:port``（去协议）供
        interaction_url / protocol_callback 拼接本地回环地址。
        """
        base = enable_local_oob()
        if not base:
            return None
        return str(base).split("://", 1)[-1].rstrip("/")

    @staticmethod
    def _interactsh_server_args() -> List[str]:
        """A1.2：自部署 server 参数；未配置返回空列表（走公共服务器）。"""
        if _OOB_INTERACTSH_SERVER:
            return ["-server", _OOB_INTERACTSH_SERVER]
        return []

    async def _request_interactsh_domain(self) -> Optional[str]:
        """interactsh-client v1.3.x 注册带外域名。
        （2026-10-15 更正：原写「会话文件跨调用复用」，但调用点从不传 `-sf`，
          会话文件实际未被工具使用 —— 该机制未实现，故不作此声明。）

        该版本无 print-and-exit / -poll/-domain 子命令：以「-json -ps -psf
        <payload_store>」短超时启动，注册域名写入 payload 文件（缺布尔旗标 -ps 时
        -psf 只命名文件而不写出，这正是 2026-10-15 修掉的 bug）。
        2026-10-15 更正：本函数**并未**传 `-sf`（会话文件续期未实现，原 `sf` 死代码已删）；
        回调不靠"重启进程续会话"，而由常驻订阅进程累积（见 `_start_itsh_stream`）。
        """
        # 审计Q：熔断期内不再尝试（避免每次注册白等 8s）
        if time.monotonic() < _ITSH_DOWN_UNTIL:
            logger.debug("[OOB] interactsh 短期熔断中，直接跳过（走 dnslog）")
            return None
        cached = _DOMAIN_CACHE.get("interactsh")
        if cached:
            self._itsh_session_file = _INTERACTSH_SESSION.get("interactsh")
            return cached
        if not resolve_tool_path("interactsh-client"):
            logger.info("[OOB] interactsh-client 未安装，跳过 interactsh 通道。")
            return None
        try:
            tag = secrets.token_hex(4)
            # 2026-10-15：此处原创建 `sf = .../itsh_{tag}.yaml`，只用一条 noqa
            # 抑制注释把它标成"未使用"，从不传给 `-sf`（调用点固定传 session_file=""）
            # ⇒ 创建后即丢弃的纯死代码。且它基于 `tempfile.gettempdir()`（父进程视角），
            # 而 run_tool 会把子进程的 TEMP/TMP/TMPDIR 无条件改钉到 `_runtime_cache/tool_cwd`
            # （tool_registry.py `_tool_child_env`）⇒ 父进程算出的路径与实际写出目录不一致。
            # 会话文件续期不在本次修复范围，故直接删除该创建与 noqa。
            ps = os.path.join(tempfile.gettempdir(), f"itsh_{tag}_payload.txt")
            server_note = f" (server={_OOB_INTERACTSH_SERVER})" if _OOB_INTERACTSH_SERVER else ""
            logger.info(f"[OOB] 注册 interactsh 域名{server_note}")
            # 短超时注册：即便 8s 后被 kill，注册与会话在服务端持续有效
            # 2026-10-15 更正（原注释为**假**）：本机 client 的 -h 里 -sf / -nf / -ps
            # 都在，传 -sf 既不打印 usage 也不 exit。该假前提正是当年丢弃 -sf 路线的原因。
            # 本次只补真正缺失的布尔旗标 -ps：缺它时 -psf 仅"命名"目标文件而**不激活**
            # payload store ⇒ 文件永不写出 ⇒ 注册域名永远取不到（注册白等 8s 后降级 dnslog）。
            result = await run_tool(
                "interactsh-client",
                args=self._interactsh_server_args()
                + ["-json", "-ps", "-psf", ps, "-pi", "3"],
                timeout=8,
            )
            domain = self._extract_itsh_domain("", ps, result.get("stdout", ""))
            if domain:
                global _ITSH_FAIL_STREAK
                _ITSH_FAIL_STREAK = 0
                self._itsh_payload_file = ps
                _DOMAIN_CACHE["interactsh"] = domain
                logger.info(f"[OOB] 已注册 interactsh 域名: {domain}")
                # 2026-10-15 更正：本机 client **支持** -sf；此处仍走常驻子进程订阅
                # （见 _start_itsh_stream）—— 会话文件续期不在本次修复范围。
                await self._start_itsh_stream(ps)
                return domain
            err = result.get("stderr") or result.get("error") or ""
            logger.warning(f"[OOB] interactsh 注册未取到域名 rc={result.get('returncode', -1)} err={err[:200]}")
            _mark_itsh_failure()
        except Exception as e:  # noqa: BLE001
            logger.warning(f"[OOB] interactsh 申请域名失败: {e}")
            _mark_itsh_failure()
        return None

    @staticmethod
    def _extract_itsh_domain(session_file: str, payload_file: str, stdout: str) -> Optional[str]:
        """从 payload 文件 / 会话文件 / 标准输出三处揪出注册的 oast 根域名。"""
        candidates = [stdout]
        for path in (payload_file, session_file):
            if path and os.path.exists(path):
                try:
                    with open(path, encoding="utf-8", errors="replace") as f:
                        candidates.append(f.read()[:2000])
                except OSError:
                    audit_suppressed()
        for text in candidates:
            m = _OAST_DOMAIN_RE.search(text or "")
            if m:
                return m.group(1)
        return None

    async def _request_dnslog_domain(self) -> Optional[str]:
        """dnslog.cn 备选通道（HTTP，无二进制依赖）。

        会话语义：dnslog.cn 用 cookie 把「session ↔ 当前域名」绑定，重复调用
        getdomain.php 会切换绑定并使旧域名下的记录不可查。故域名必须缓存复用
        （与 interactsh 通道一致）：否则引擎侧 get_interactsh_poll 新建 channel
        时会反复重新申请 → 共享 session 的 cookie 漂移 → 已注入 token 的回调
        永远查不到（真扫实证：auto 降级链 0 hits，显式 dnslog 3 hits）。
        """
        cached = _DOMAIN_CACHE.get("dnslog")
        if cached:
            return cached
        try:
            from vulnclaw.core.utils import get_shared_session
            import aiohttp
            session = await get_shared_session()
            url = "http://www.dnslog.cn/getdomain.php"
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=8)) as resp:
                text = await resp.text()
            text = (text or "").strip()
            if text and "." in text and " " not in text:
                _DOMAIN_CACHE["dnslog"] = text
                logger.info(f"[OOB] 已申请 dnslog 域名: {text}")
                return text
        except Exception as e:  # noqa: BLE001
            logger.warning(f"[OOB] dnslog 申请失败: {e}")
        return None

    async def _request_webhook_domain(self) -> Optional[str]:
        """webhook.site 通道（2026-09-21 新增；本环境唯一可达的 OOB 通道）。

        返回 token uuid（该通道**无域名**，故 `interaction_url` 特判成
        `<base>/<uuid>/<token>`；`dns_label` 返回 None = 无 DNS 型回调）。

        网络纪律：用**直连 aiohttp 会话**（不经外部代理）—— 第三方服务不该混进
        目标流量/污染请求历史；`aiohttp` 默认不读环境代理变量，天然直连。
        """
        if not _OOB_WEBHOOK_ENABLED:
            return None
        cached = _DOMAIN_CACHE.get("webhook")
        if cached:
            self._wh_uuid = cached
            return cached
        try:
            import aiohttp
            async with aiohttp.ClientSession() as _s:
                async with _s.post(
                        f"{_OOB_WEBHOOK_BASE}/token",
                        timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    # 实测 webhook.site 的 `POST /token` 返回 **201**（不是 200）⇒ 判 2xx
                    if resp.status not in (200, 201, 202):
                        logger.warning(f"[OOB] webhook.site 申请失败: HTTP {resp.status}")
                        return None
                    data = await resp.json(content_type=None)
            uuid = str((data or {}).get("uuid") or "").strip()
            if uuid:
                self._wh_uuid = uuid
                # 返回值必须是**带点**的形态：调用方（`collaborator_generate` 等）用
                # `"." in domain` 判定"是否真的拿到通道"，而裸 uuid 没有点 ⇒ 会被误判成
                # "无可用 OOB 通道，本轮跳过 OOB 检测"（实测踩到：token 申请成功却全轮跳过）。
                _dom = "%s/%s" % (_OOB_WEBHOOK_BASE.split("//", 1)[-1].rstrip("/"), uuid)
                _DOMAIN_CACHE["webhook"] = _dom
                logger.info(
                    f"[OOB] 已申请 webhook.site token: {uuid}"
                    f"（回连 URL = {_OOB_WEBHOOK_BASE}/{uuid}/<token>）")
                return _dom
            logger.warning("[OOB] webhook.site 申请响应无 uuid")
        except Exception as e:  # noqa: BLE001
            logger.warning(f"[OOB] webhook.site 申请失败: {e}")
        return None

    # ----------------------------------------------------------
    # token 与地址拼接
    # ----------------------------------------------------------
    @staticmethod
    def new_token() -> str:
        return _new_token()

    def require_domain(self) -> Optional[str]:
        return self._domain

    def interaction_url(self, token: str, scheme: str = "https") -> Optional[str]:
        """返回触发回调的 URL：<scheme>://<token>.<domain>/。无域名返回 None。

        selfhost 模式：本机监听器无域名概念，回调落在路径上
        （如 http://127.0.0.1:54321/{token}）。
        """
        if not self._domain:
            return None
        if self._resolved_provider == "selfhost":
            return f"http://{self._domain}/{token}"
        if self._resolved_provider == "webhook":
            # 无域名：回调 URL 即 https://webhook.site/<uuid>/<token>（token 落在路径上，
            # 轮询按"uuid 之后的第一段"取值，见 _poll_webhook）。
            # `_domain` 可能是 "webhook.site/<uuid>" 形态 ⇒ 取末段当 uuid。
            _uid = self._wh_uuid or str(self._domain).split("/")[-1]
            return f"{_OOB_WEBHOOK_BASE}/{_uid}/{token}"
        return f"{scheme}://{token}.{self._domain}/"

    def dns_label(self, token: str) -> Optional[str]:
        """返回用于 DNS 类注入的完整子域：<token>.<domain>。"""
        if not self._domain:
            return None
        if self._resolved_provider == "selfhost":
            return None  # selfhost 无 DNS 型回调（本机监听器捕获 HTTP/LDAP/TCP）
        if self._resolved_provider == "webhook":
            return None  # webhook 同为 URL 型、无 DNS 型回调（调用方按 make_probe 的 dns 槽兜底）
        return f"{token}.{self._domain}"

    # ----------------------------------------------------------
    # A1.3：多协议回调构造（LDAP/RMI/SMB/SMTP + 既有 DNS/HTTP）
    # 通道层统一支持这些协议的回调目标串；引擎据此构造对应 payload，
    # 目标一旦以任一协议回连 <token>.<domain>，interactsh 即记录该协议回调。
    # ----------------------------------------------------------
    def protocol_callback(self, token: str, proto: str) -> Optional[str]:
        """返回指定协议的带外回调目标串（供引擎构造 payload）。无域名返回 None。

        selfhost 模式：仅 HTTP/LDAP(TCP) 型可回连本机监听器（DNS/SMB/RMI/SMTP
        无法指向 127.0.0.1 路径），返回本地回环地址；其余协议返回 None。
        """
        if not self._domain or not token:
            return None
        proto = str(proto).lower()
        if self._resolved_provider == "selfhost":
            if proto in ("http", "https"):
                return f"http://{self._domain}/{token}"
            if proto == "ldap":
                _ldap = local_oob_ldap_base()  # ldap://127.0.0.1:PORT
                return f"{_ldap}/{token}" if _ldap else None
            return None  # DNS/SMB/RMI/SMTP 型 selfhost 无法回连
        if proto == "dns":
            return f"{token}.{self._domain}"
        if proto in ("http", "https"):
            return f"{proto}://{token}.{self._domain}/"
        if proto == "ldap":
            return f"ldap://{token}.{self._domain}/"
        if proto == "rmi":
            return f"rmi://{token}.{self._domain}/"
        if proto == "smtp":
            return f"{token}.{self._domain}"
        if proto == "smb":
            # UNC 路径形式：\\<token>.<domain>\share
            return f"\\\\{token}.{self._domain}\\share"
        return f"{token}.{self._domain}"

    def protocol_probes(self, token: str) -> Dict[str, str]:
        """返回全部支持协议的回调目标串，用于一次性发起多协议盲打。"""
        out: Dict[str, str] = {}
        for proto in _OOB_PROTOCOLS:
            cb = self.protocol_callback(token, proto)
            if cb:
                out[proto] = cb
        return out

    # ----------------------------------------------------------
    # 回调查询
    # ----------------------------------------------------------
    async def poll(self, timeout: int = 15) -> List[OOBInteraction]:
        """拉取所有回调（未过滤），并落入进程内审计链（A1.4）。无通道或失败返回空列表。"""
        items: List[OOBInteraction] = []
        if not self._domain:
            return items
        try:
            if self._resolved_provider == "interactsh":
                items = await self._poll_interactsh(timeout)
            elif self._resolved_provider == "webhook":
                items = await self._poll_webhook(timeout)
            elif self._resolved_provider == "dnslog":
                items = await self._poll_dnslog(timeout)
            elif self._resolved_provider == "selfhost":
                items = self._poll_selfhost()
        except Exception as exc:  # noqa: BLE001
            # SP15-B 自证口径：任何回查异常（含超时/网络抖动）一律返回空，绝不抛错
            logger.debug(f"[OOB] poll 异常（忽略，返回空）: {exc}")
            # 审计N：标记轮询故障（见 wait_for_interaction 的统计口径）
            self._last_poll_error = str(exc)[:200]
            items = []
        if items:
            for _it in items:  # SP14.3-B：通道 provider 随证据链传递
                _it.channel = self._resolved_provider or _it.channel
        self.record_interactions(items)  # A1.4：回调证据链持久化 + 去重
        return items

    async def _poll_webhook(self, timeout: int = 15) -> List[OOBInteraction]:
        """拉取 webhook.site 记录并转成 OOBInteraction（token = 回调 URL 的**末段路径**）。

        为什么按末段取 token：`interaction_url` 生成的是 `<base>/<uuid>/<token>`，
        目标回连时该路径原样到达 ⇒ 末段即本次注入的 token，与其它通道
        "<token>.<domain>" 的精确匹配语义一致（防串台，见 interactions_for）。
        异常一律静默并记 `_last_poll_error`（fail-open；按 N 号审计口径，
        "我们没问到"绝不累加目标级熔断——否则通道故障会被误判成"目标外发被封禁"）。
        """
        uuid = str(self._wh_uuid or "").strip()
        if not uuid:
            # 缓存里可能是 "webhook.site/<uuid>" 的域名形态（见 _request_webhook_domain）
            _cached = str(_DOMAIN_CACHE.get("webhook") or "").strip()
            uuid = _cached.split("/")[-1] if "/" in _cached else _cached
        if not uuid:
            return []
        out: List[OOBInteraction] = []
        try:
            import aiohttp
            url = (f"{_OOB_WEBHOOK_BASE}/token/{uuid}/requests"
                   f"?sorting=newest&per_page=100")
            async with aiohttp.ClientSession() as _s:
                async with _s.get(url, timeout=aiohttp.ClientTimeout(
                        total=max(6, min(int(timeout or 15), 20)))) as resp:
                    if resp.status != 200:
                        self._last_poll_error = f"webhook HTTP {resp.status}"
                        return []
                    data = await resp.json(content_type=None)
            for rec in ((data or {}).get("data") or []):
                try:
                    _u = str(rec.get("url") or "")
                    _path = _u.split("?", 1)[0]
                    _seg = [s for s in _path.rstrip("/").split("/") if s]
                    # token =「uuid 之后的第一段」为**权威**判据（我们生成的形态就是
                    # `<base>/<uuid>/<token>`）——**不能只认末段**：真实 SSRF 回连时目标常在
                    # 其后追加路径/文件名（实测：`<base>/<uuid>/<token>/x.txt` 末段是后缀）。
                    if uuid and uuid in _seg:
                        _after = _seg[_seg.index(uuid) + 1:]
                    else:
                        _after = _seg[2:] if len(_seg) > 2 else []   # 跳过 scheme/host
                    _tok = _after[0] if _after else ""
                    # 极端兜底：结构被改写时找 hex token，但**必须排除 uuid 自身的片段**
                    # （否则会命中 `11111111-...` 这种 uuid 前 8 位，把无关记录错绑成本次 token）。
                    if not _tok:
                        _cand = re.findall(r"\b([0-9a-f]{8,})\b", _path.lower())
                        _tok = next((c for c in _cand
                                     if not (uuid and c in uuid.lower())), "")
                    if not _tok or _tok == uuid:
                        continue
                    out.append(OOBInteraction(
                        token=_tok, protocol="http", tag="http",
                        time=str(rec.get("created_at") or ""),
                        from_addr=str(rec.get("ip") or ""),
                        raw_protocol=f"{rec.get('method') or 'GET'} {_u}"[:200],
                        extra=rec, channel="webhook"))
                except Exception:  # noqa: BLE001 - 单条记录异常不影响整批
                    continue
        except Exception as e:  # noqa: BLE001
            self._last_poll_error = f"webhook poll error: {e}"[:200]
            logger.debug(f"[OOB] webhook 轮询失败: {e}")
        return out

    def _poll_selfhost(self) -> List[OOBInteraction]:
        """selfhost 回调拉取：扫描本机 hits 文件，把含 token 的行转成交互。

        行形态：HTTP 型为请求路径（首段即 token），LDAP 型为 "ldap <会话文本>"。
        token 为 ≥8 位十六进制随机串，正则提取防串台；无 token 行忽略。
        """
        try:
            from vulnclaw.config import settings as _st
            hits = str(getattr(_st, "oob_hits_file", "") or "").strip()
        except Exception:  # noqa: BLE001
            return []
        if not hits or not os.path.exists(hits):
            return []
        _tok_re = re.compile(r"\b([0-9a-f]{8,})\b")
        out: List[OOBInteraction] = []
        try:
            with open(hits, "r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    m = _tok_re.search(line.lower())
                    if not m:
                        continue
                    token = m.group(1)
                    proto = "ldap" if line.lower().startswith("ldap") else "http"
                    # 同一 token 同协议只入库一次（见 _SELFHOST_HIT_KEYS 注释）。
                    _key = (token, proto)
                    if _key in _SELFHOST_HIT_KEYS:
                        continue
                    _SELFHOST_HIT_KEYS.add(_key)
                    out.append(OOBInteraction(
                        token=token, protocol=proto, tag=proto,
                        raw_protocol=line[:120], channel="selfhost",
                    ))
        except OSError:
            pass
        return out

    async def _poll_interactsh(self, timeout: int) -> List[OOBInteraction]:
        if not load_tool_config("interactsh-client"):
            return []
        if not self._itsh_session_file:
            self._itsh_session_file = _INTERACTSH_SESSION.get("interactsh")
        # 2026-10-15 更正（原注释为**假**）：本机 interactsh-client **支持** -sf。
        # 这里仍用常驻子进程累积的回调缓冲（进程级缓冲 + atexit 兜底 terminate），
        # 不走"重启进程续会话"；会话文件续期不在本次修复范围。
        if self._itsh_proc is None and not self._itsh_buffer:
            await self._start_itsh_stream(self._itsh_payload_file)
        if self._itsh_proc is None and not self._itsh_buffer:
            logger.debug("[OOB] interactsh 常驻订阅未就绪，本次无回调")
            return []
        if not self._itsh_buffer:
            # 给常驻进程一点时间收回调（受 timeout 约束，绝不空转）
            await asyncio.sleep(min(1.5, max(0.3, timeout * 0.2)))
        out = list(self._itsh_buffer)
        self._itsh_buffer.clear()
        return out

    # ----------------------------------------------------------
    # 审计O：interactsh 常驻订阅（不走 -sf 续会话，改用常驻进程订阅回调）
    # ----------------------------------------------------------
    async def _start_itsh_stream(self, payload_file: str) -> None:
        """以常驻子进程订阅回调。

        本实现不走 -sf"短超时注册 → 重启续轮询"，而是常驻并持续把
        交互以 JSONL 打到 stdout；这里起后台读取协程累积到缓冲，poll 时取走。
        进程退出由 atexit 兜底 terminate，绝不泄漏。
        """
        if self._itsh_proc is not None:
            return
        exe = resolve_tool_path("interactsh-client")
        if not exe:
            return
        try:
            self._itsh_payload_file = payload_file or self._itsh_payload_file
            args = [exe] + self._interactsh_server_args() + [
                "-json", "-ps", "-psf", self._itsh_payload_file, "-pi", "3"]
            self._itsh_proc = await asyncio.create_subprocess_exec(
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            atexit.register(self._kill_itsh_sync)
            self._itsh_reader_task = asyncio.create_task(self._read_itsh_stream())
            logger.info("[OOB] interactsh 常驻订阅已启动")
        except Exception as e:  # noqa: BLE001
            logger.warning(f"[OOB] interactsh 常驻订阅启动失败: {e}")
            self._itsh_proc = None

    async def _read_itsh_stream(self) -> None:
        """后台读取常驻进程 stdout，按行解析交互并入缓冲。"""
        proc = self._itsh_proc
        if proc is None or proc.stdout is None:
            return
        try:
            async for raw in proc.stdout:
                line = raw.decode("utf-8", errors="replace").strip()
                if not line.startswith("{") or '"protocol"' not in line.lower():
                    continue
                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(data, dict):
                    continue
                proto = str(data.get("protocol") or data.get("type") or "unknown").lower()
                token = self._extract_itsh_token(data)
                if not token:
                    continue
                # 2026-10-15：真实 wire 是 kebab-case `raw-request`（旧实现只读
                # snake_case `raw_request` ⇒ raw_protocol 恒为空）；两者都读。
                raw_req = str(data.get("raw-request") or data.get("raw_request") or "")
                self._itsh_buffer.append(OOBInteraction(
                    token=token, protocol=proto,
                    tag=str(data.get("type") or proto),
                    time=str(data.get("timestamp") or ""),
                    from_addr=str(data.get("remote_address") or ""),
                    raw_protocol=raw_req.split("\r\n", 1)[0][:120],
                    extra=data,
                ))
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            logger.debug(f"[OOB] interactsh 流读取结束: {e}")


    def _extract_itsh_token(self, data: Dict) -> str:
        """从一条 interactsh 交互里解析「触发回调的 token」。

        2026-10-15 修复（真 wire）：interactsh-client 1.3.x 的 JSON 是 **kebab-case**
        （`full-id` / `unique-id` / `raw-request` / `q-type`），旧实现只认
        camelCase/snake_case（`fullId` / `subdomain` / …）⇒ **每条真回调都被静默丢弃**。

        ⚠️ 只加别名**不够**：`full-id` 形如 `<scan-token>.<unique-id>`，**不带**注册域名
        后缀，会被下面「必须以 .<domain> 结尾」的守卫拒掉，再回落到 `unique-id`
        （关联 id，**不是**注入的 scan token）⇒ 绑定到错误的 token。

        规则 A（真实 wire，kebab 优先）：
            token = full-id 去掉尾随 ".<unique-id>"；
            full-id == unique-id ⇒ 裸域回调（无前缀）⇒ 丢弃（返回 ""）；
            无点的 full-id 即关联 id 本身 ⇒ 丢弃。
            实测 10 条真回调可 recover 出注入的 scan token
            （_runtime_cache/verify/acc/tools10_itsh_rule.py），且该 token 出现在
            `raw-request` 里，满足 oob_interactsh.py:79-81 的 `scan_id in raw` 匹配。

        规则 B（旧 camelCase / 自部署服务端，保留原防串台守卫）：
            FQDN 候选值必须收口于本次注册域名，且不得就是根域名本身；
            裸标签（无点，如某些版本的 shorthost）无法判定归属，沿用旧行为。

        两规则都不可信时返回 ""（该条交互丢弃）。
        """
        domain = str(self._domain or _DOMAIN_CACHE.get("interactsh") or "")
        domain = domain.strip(".").lower()
        # ---- 规则 A：真实 wire（kebab-case，优先）----------------------
        full_id = str(data.get("full-id") or data.get("fullId") or "").strip().strip(".")
        unique_id = str(data.get("unique-id") or data.get("uniqueId") or "").strip().strip(".")
        if full_id:
            if unique_id and full_id == unique_id:
                return ""       # 裸域回调：无注入 token，丢弃
            if unique_id and full_id.endswith("." + unique_id):
                head = full_id[: -(len(unique_id) + 1)]
                if head:
                    return head
            low = full_id.lower()
            if domain and low.endswith("." + domain):
                head = full_id[: -(len(domain) + 1)]
                if head and head != domain:
                    return head
            if "." not in full_id:
                return ""       # 无点的 full-id = 关联 id 本身，不是注入 token
        # ---- 规则 B：旧 camelCase / 自部署服务端（保留原防串台守卫）------
        for key in ("fullId", "full-id", "subdomain", "token", "dns_name", "shorthost"):
            val = str(data.get(key) or "").strip().strip(".")
            if not val:
                continue
            head = val.split(".", 1)[0]
            if not head or head == domain:
                continue
            if "." in val and domain:
                low = val.lower()
                if low == domain or not low.endswith("." + domain):
                    continue  # 非本通道注册域名 → 该字段不可信，试下一个候选字段
            return head
        return ""

    def _kill_itsh_sync(self) -> None:
        """同步兜底：进程退出前终止常驻子进程（atexit 注册）。"""
        proc = getattr(self, "_itsh_proc", None)
        if proc is not None and proc.returncode is None:
            try:
                proc.terminate()
            except Exception:  # noqa: BLE001
                audit_suppressed()
        self._itsh_proc = None

    async def aclose(self) -> None:
        """显式释放常驻订阅（扫描结束调用；atexit 为兜底）。"""
        if self._itsh_reader_task is not None:
            self._itsh_reader_task.cancel()
            try:
                await self._itsh_reader_task
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                audit_suppressed()
            self._itsh_reader_task = None
        self._kill_itsh_sync()

    async def _poll_dnslog(self, timeout: int) -> List[OOBInteraction]:
        try:
            from vulnclaw.core.utils import get_shared_session
            import aiohttp
            session = await get_shared_session()
            url = "http://www.dnslog.cn/getrecords.php"
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=timeout)) as resp:
                text = await resp.text()
            text = (text or "").strip()
            if not text:
                return []
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                return []
            out = []
            # dnslog.cn 的记录可能为「对象(dict)」或「数组[hostname,IP,time]」两种形态，均兼容
            for rec in data if isinstance(data, list) else []:
                if isinstance(rec, dict):
                    raw = str(rec.get("data") or "")
                    ip = str(rec.get("remote_ip") or "")
                    t = str(rec.get("time") or "")
                elif isinstance(rec, list) and rec:
                    raw = str(rec[0] or "")
                    ip = str(rec[1]) if len(rec) > 1 else ""
                    t = str(rec[2]) if len(rec) > 2 else ""
                else:
                    continue
                head = str(raw).split(".", 1)[0]
                out.append(OOBInteraction(
                    token=head, protocol="dns", tag="dns",
                    time=t, from_addr=ip, extra={"data": raw, "time": t, "remote_ip": ip},
                ))
            return out
        except Exception as e:  # noqa: BLE001
            logger.warning(f"[OOB] dnslog poll 异常: {e}")
            # 审计N：dnslog 为明文第三方、常被限流，其异常同样不计入目标熔断
            self._last_poll_error = f"dnslog poll error: {e}"[:200]
        return []

    # ----------------------------------------------------------
    # 按 token 判定
    # ----------------------------------------------------------
    async def interactions_for(self, token: str, timeout: int = 15) -> List[OOBInteraction]:
        """返回匹配指定 token 的回调（精确相等，大小写不敏感）。

        poll 取走缓冲后，未被本次过滤命中的其它 token 回调只留在审计链；
        本次未命中时按 token 兜底查审计链，避免"并发等待时回调被先行 token
        的 poll 取走"造成的漏绑定（token 每次注入随机生成，精确匹配无串台风险）。
        """
        token = token.strip().lower()
        if not token:
            return []
        fresh = [it for it in await self.poll(timeout=timeout)
                 if it.token and it.token.lower() == token]
        if fresh:
            return fresh
        return list(get_oob_audit(token))

    def _local_hits(self, token: str) -> List[OOBInteraction]:
        """纯内存查取：审计链 + 当前缓冲中匹配 token 的回调（零网络零等待）。

        熔断快速路径专用——熔断的设计目标是"不为注定无回连的等待买单"，但
        已经收到的回调是实锤，必须能在零成本的前提下发现并解除熔断。
        """
        token = token.strip().lower()
        if not token:
            return []
        out = list(get_oob_audit(token))
        for it in list(self._itsh_buffer):
            if it.token and it.token.lower() == token and it not in out:
                out.append(it)
        # selfhost 通道：hits 文件是本进程「已收到回调」的真源，可能尚未经 poll
        # 落入审计链——熔断快速路径同样零成本地查一次（FN 防护语义与缓冲一致）。
        if self._resolved_provider == "selfhost":
            _chan = local_oob_channel(token)
            if _chan and not any(it.token and it.token.lower() == token for it in out):
                out.append(OOBInteraction(
                    token=token, protocol=_chan, tag=_chan,
                    raw_protocol="selfhost hits file", channel="selfhost",
                ))
        return out

    async def wait_for_interaction(self, token: str, timeout: int = 15,
                                   interval: float = 1.5,
                                   target: str = "") -> List[OOBInteraction]:
        """轮询等待该 token 出现回调。命中返回命中列表，超时/熔断返回空。

        P0：``target`` 传入当前扫描目标。若该目标已连续零回调达阈值（外发被封禁）
        或通道处于熔断期，则跳过等待直接返回空——不再为注定无回连的等待买单。
        熔断只跳过"等待"，不产生任何 finding，不影响误报率。
        """
        token = token.strip().lower()
        if not self._domain or not token:
            return []
        # 熔断快速路径：零网络、零等待地查一次内存（缓冲 + 审计链）——已收到的
        # 实锤不应因熔断被当成"无回连"漏掉（FN 防护）；内存无命中才真正跳过等待，
        # 保持熔断"不再为注定无回连的等待买单"的成本语义。
        if is_oob_blocked(target):
            hits = self._local_hits(token)
            if not hits:
                logger.debug(f"[OOB] 熔断生效，跳过 token={token} 的带外等待（target={target or '*'}）")
                return []
            logger.info(f"[OOB] 熔断中但缓冲/审计已有 token={token} 回调 → 命中并解除熔断")
            if not self._last_poll_error:
                record_oob_result(target, True)
            return hits
        deadline = time.monotonic() + timeout
        hits: List[OOBInteraction] = []
        while time.monotonic() < deadline:
            hits = await self.interactions_for(token, timeout=min(6, timeout))
            if hits:
                logger.info(f"[OOB] token={token} 捕获 {len(hits)} 条回调 → 实锤")
                break
            await asyncio.sleep(min(interval, max(0.5, deadline - time.monotonic())))
        else:
            logger.debug(f"[OOB] token={token} 在 {timeout}s 内未收到回调")
        # 驱动目标级熔断：命中清零、未命中累加。
        # 审计N：轮询本身故障（超时/异常/通道错）时**不**累加——那是"我们没问到"，
        # 不是"目标没回连"。否则通道故障会被误判成"目标外发被封禁"，在真实目标
        # 上永久关闭 OOB 检测（等于自废盲打能力）。
        if self._last_poll_error:
            logger.debug(
                f"[OOB] 轮询故障({self._last_poll_error[:80]})，"
                f"本次不计入目标熔断统计（target={target or '*'}）"
            )
        else:
            record_oob_result(target, bool(hits))
        return hits

    # ----------------------------------------------------------
    # 便捷：一次盲打探测（申请域名 + 生成 token + 地址）
    # ----------------------------------------------------------
    async def make_probe(self, scheme: str = "https") -> Optional[Dict]:
        """一步拿到探测所需信息；通道不可用返回 None。

        selfhost 无 DNS 型回调（dns_label 返回 None），dns 槽位兜底成
        HTTP 回调地址，避免下游 payload 模板替换时拿到 None 报错。
        """
        domain = await self.request_domain()
        if not domain:
            return None
        token = self.new_token()
        return {
            "domain": domain,
            "provider": self._resolved_provider,
            "token": token,
            "url": self.interaction_url(token, scheme),
            "dns": self.dns_label(token) or self.interaction_url(token, "http"),
        }

    # ----------------------------------------------------------
    # 盲打闭环：一次调用完成「申请 → 登记 → 注入地址 → 等待 → 实锤判定」
    # ----------------------------------------------------------
    async def make_blind_probe(
        self,
        *,
        finding_id: str = "",
        endpoint: str = "",
        parameter: str = "",
        vuln_type: str = "",
        scheme: str = "https",
    ) -> Optional[Dict]:
        """申请带外通道并登记本次注入；返回可直接用于 payload 的探测信息。

        与 make_probe 的区别：token 与 (finding, endpoint, parameter, payload)
        绑定登记进注入档案，回调回来时才能**确定性**还原到这次注入。返回字典在
        make_probe 五键之外多一个 `injection`（OOBInjection.to_dict()）。
        通道不可用或 token 登记失败 → None（fail-closed，绝不发无据 payload）。
        """
        probe = await self.make_probe(scheme)
        if not probe:
            return None
        rec = register_injection(
            probe.get("token", ""),
            finding_id=finding_id,
            endpoint=endpoint,
            parameter=parameter,
            payload=str(probe.get("url") or ""),
            vuln_type=vuln_type,
            channel=str(probe.get("provider") or ""),
        )
        if rec is None:
            return None
        probe["token"] = rec.token
        probe["injection"] = rec.to_dict()
        return probe

    async def confirm_blind_finding(
        self,
        finding: Dict,
        *,
        timeout: int = 15,
        target: str = "",
    ) -> Dict:
        """长轮询带外通道，收到**精确匹配**的回调就把 finding 判为带外实锤。

        只做两件事：await self.wait_for_interaction(token) + oob_confirm_finding。
        未收到回调 / 收到的是未登记 token 的回调 → 原样返回（不写确认字段），
        调用方据此维持 pending_review。返回的是新 dict，调用方入参不被修改。
        """
        f = dict(finding) if isinstance(finding, dict) else {}
        tok = str(f.get("oob_token") or "").strip().lower()
        if not tok:
            fid = str(f.get("finding_id") or "").strip()
            recs = injections_for_finding(fid) if fid else []
            if not recs:
                return f
            tok = recs[0].token
        hits = await self.wait_for_interaction(tok, timeout=timeout, target=target)
        return oob_confirm_finding(f, interactions=list(hits or []), token=tok)

    # ----------------------------------------------------------
    # A1.4：回调证据链审计 / 去重 / 复核
    # ----------------------------------------------------------
    def _record_interaction(self, it: "OOBInteraction") -> None:
        """单条回调去重入库（进程内 + JSONL 落盘跨进程审计）。"""
        key = (it.token, it.protocol, it.time, it.from_addr, it.raw_protocol)
        if key in _OOB_AUDIT_SEEN:
            return
        _OOB_AUDIT_SEEN.add(key)
        _OOB_AUDIT.append(it)
        # P3-13：内存审计链封顶（落盘在先，磁盘保完整；内存只留最近 N 条）。
        # 裁剪时同步重建去重集，避免 SEEN 无界增长。
        if len(_OOB_AUDIT) > _OOB_AUDIT_MAX:
            del _OOB_AUDIT[: len(_OOB_AUDIT) - _OOB_AUDIT_MAX]
            _OOB_AUDIT_SEEN.clear()
            for _it in _OOB_AUDIT:
                _OOB_AUDIT_SEEN.add(
                    (_it.token, _it.protocol, _it.time, _it.from_addr, _it.raw_protocol))
        _append_oob_evidence_jsonl(
            it.evidence_view(channel=self._resolved_provider or ""))

    def record_interactions(self, items: List["OOBInteraction"]) -> None:
        """批量入库（忽略非 OOBInteraction）。

        T2：所有回调都经这里入库（poll 落审计链的同一点），顺带把它喂给
        持久 case 索引，于是任何通道（含 webhook.site 这类隐式通道）的回调都能兜上
        已登记的 case，调用方零改动。索引写失败绝不影响回调
        入库（fail-open）。
        """
        for it in (items or []):
            if isinstance(it, OOBInteraction):
                self._record_interaction(it)
        try:
            ingest_interactions(items, channel=self._resolved_provider or "")
        except Exception as exc:  # noqa: BLE001 - 索引是增强项，绝不影响主流程
            logger.debug(f"[OOB] 持久索引入库失败（忽略）: {exc}")

    def get_audit(self, token: Optional[str] = None) -> List["OOBInteraction"]:
        """查询审计链：不传 token 返回全部；传 token 仅返回该 token 的回调。"""
        if not token:
            return list(_OOB_AUDIT)
        t = token.strip().lower()
        return [it for it in _OOB_AUDIT if it.token and it.token.lower() == t]

    @staticmethod
    def audit_size() -> int:
        """当前审计链条数。"""
        return len(_OOB_AUDIT)


async def make_oob_probe(scheme: str = "https") -> Optional[Dict]:
    """模块级便捷入口：engine 内一行拿到 OOB 探测地址。"""
    return await OOBChannel().make_probe(scheme)


def get_oob_audit(token: Optional[str] = None) -> List["OOBInteraction"]:
    """模块级审计查询：跨 OOBChannel 实例汇总（A1.4）。

    供非引擎侧（verify、报告聚合、事后审计）直接读取进程内累积的全部 OOB 回调，
    无需持有具体通道实例。
    """
    if not token:
        return list(_OOB_AUDIT)
    t = token.strip().lower()
    return [it for it in _OOB_AUDIT if it.token and it.token.lower() == t]


# ----------------------------------------------------------
# SP14.3-B：结构化证据落盘（跨进程审计 + A 线 evidence 组装的数据源）
# 每条回调入库时同步追加一行 evidence_view()（oob_ts/oob_channel/oob_token/
# oob_detail），写失败静默——落盘是增强项，绝不影响盲打主流程。
# ----------------------------------------------------------
_OOB_EVIDENCE_RELPATH = ("_runtime_cache", "metrics", "oob_interactions.jsonl")


def _oob_evidence_path() -> str:
    root = os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))))
    return os.path.join(root, *_OOB_EVIDENCE_RELPATH)


def _append_oob_evidence_jsonl(view: Dict) -> None:
    try:
        path = _oob_evidence_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(view, ensure_ascii=False) + "\n")
    except OSError as exc:
        logger.debug(f"OOB 证据落盘失败（忽略）: {exc}")


def get_oob_evidence(token: Optional[str] = None) -> List[Dict]:
    """模块级结构化证据查询（SP14.3-B，A 线一行调用）：返回 evidence_view 列表。

    与 get_oob_audit 同源；A 侧按 evidence.oob_* 直接展开写入 finding/报告。
    """
    return [it.evidence_view() for it in get_oob_audit(token)]


# ----------------------------------------------------------
# T1–T4：持久化 case↔callback 索引（跨任务存活 / 重启不丢 / 延迟投递容忍）
# ----------------------------------------------------------
# 背景（2026-10-16 双模型复核 36 条 SSRF 盲打「零确认」的头号嫌疑）：
#   扫描内的等待窗口（settings.oob_confirm_wait_s=60）对真实带外回调**太短** —— 真实
#   网络里 DNS/HTTP 回连可能几分钟才到；wait_for_interaction 的窗口一关，这条 finding
#   就永久停在 oob_pending，之后再没有任何东西去把回调接上。缺的不是推理，而是基础设施：
#   一个跨任务存活、落盘、重启不丢的 callback_token → case 索引，把「回调晚到」闭环。
#
# 本层只做「索引 + 匹配」，**不引入第二套 OOB 实现**：
#   · 回调来源仍是既有 OOBChannel.poll() / 审计链 _OOB_AUDIT / 命中文件；
#   · OOBChannel.record_interactions()（poll 落审计链的同一点）**自动**把新回调喂进本
#     索引 ⇒ 任何通道（含 webhook.site 这类隐式通道）都不会漏，调用方零改动；
#   · 判定层不做 IO：轮询要么由调用方的 poll 做，要么由 T4 的后台监听做。
#
# ── 三终态判定条件（写死在此防漂移；**任何路径都不会返回 refuted**）──────────────
#   1) 该 case 名下存在**精确匹配**的通道回调对象 ⇒ confirmed
#      （判定依据必须是 OOBInteraction 这类通道真实返回的回调对象；HTTP 响应体里出现
#        token 文本永不参与判定 —— 与 correlate_interaction 同一条铁律。）
#   2) 无匹配回调 **且** 窗口未过 **且** 通道健康 ⇒ inconclusive
#      （健康 = 非熔断 not is_channel_down() 且该 case 已成功注册到域名/token。
#        「窗口还没到、通道也在，只是回调还没来」——盲打类的沉默不是证据。）
#   3) 无匹配回调 **且** 窗口未过 **且** 通道不健康 ⇒ blocked: channel_unavailable
#      （不健康 = 通道级熔断中，或注册时根本没拿到域名/token。
#        **「没测」 ≠ 「测了没有」**：通道没起来，这次盲打等于没执行。）
#   4) 窗口已过（now > deadline）⇒ inconclusive: window_expired
#      （**过期标 expired，不标「未确认/已排除」**：DNS 回连可能被目标 egress 封，
#        「没收到回调」永远不能证伪盲打漏洞。）
#   5) 查不到 case_id ⇒ inconclusive（没有记录更不是证据）。
#
# ── 区分「目标发起」 vs 「扫描器/中继自身产物」（Astra 要求，判据写死）──────────────
#   a) 结构性判据：webhook.site 的 token uuid 是**我们自己申请的**，我们查询它记录的
#      接口（GET /token/<uuid>/requests）在服务端同样留痕。因此只有**路径里带注入的
#      unique token 段**的请求才算回调 —— 这正是既有 _poll_webhook 的口径
#      （token = uuid 之后的第一段）。裸查询记录的「第一段」是 requests，不在索引里
#      ⇒ 自动落空，不产生任何证据（见 _token_from_url_path）。
#   b) 来源留痕：回调的来源 IP / UA 一律原样保留（OBPCallback.from_addr /
#      .user_agent / .extra）——实测 webhook 回调含来源 IP/UA，这是区分「目标发起」
#      与「本机/中继自身访问」的依据。本层只留痕、不做判定，判定权交给上层。
#   c) 多来源：同 token 多次回调 ⇒ 计数 +1（callback_count）但仍只保留一条 case；
#      distinct_sources > 1 是**更强的证据**（不是判定条件）。
_OOB_INDEX_RELPATH = ("_runtime_cache", "oob", "index.jsonl")
OOB_INDEX_LOCK = threading.RLock()
_OOB_INDEX: Dict[str, "OOBCaseRecord"] = {}
_OOB_INDEX_LOADED = False
_OOB_WATCH_TASK: Optional[asyncio.Task] = None
_OOB_WATCH_STOP_EVENT: Optional[asyncio.Event] = None
_OOB_WATCH_STATS: Dict[str, int] = {"rounds": 0}
# 持有后台监听 task 的强引用（防 GC；完成即由 done_callback 移除）
_oob_watch_tasks: set = set()
# 可被后台监听复用的通道 provider（未知 provider 一律退化 auto，不猜）
_OOB_PROVIDERS = ("interactsh", "webhook", "dnslog", "selfhost")


class OOBCaseOutcome:
    """三终态常量表：**没有 refuted**（盲打类无法靠「没回调」证伪）。"""

    CONFIRMED = "confirmed"
    INCONCLUSIVE = "inconclusive"
    BLOCKED_CHANNEL_UNAVAILABLE = "blocked: channel_unavailable"
    INCONCLUSIVE_EXPIRED = "inconclusive: window_expired"


@dataclass
class OBPCallback:
    """一条被索引记录下来的回调（来源 IP/UA 原样保留，供区分目标发起 vs 中继产物）。"""

    token: str
    case_id: str = ""
    finding_id: str = ""
    protocol: str = ""
    time: str = ""
    from_addr: str = ""
    user_agent: str = ""
    raw_protocol: str = ""
    channel: str = ""
    at: float = 0.0
    extra: Dict = None

    def __post_init__(self):
        self.token = str(self.token or "").strip().lower()
        if self.extra is None:
            self.extra = {}
        if not self.at:
            self.at = time.time()

    @property
    def source_key(self) -> str:
        """来源身份（多来源判据）：IP 优先，退化到 UA，再退化到原始首行。"""
        return (self.from_addr or self.user_agent
                or (self.raw_protocol or "")[:64] or "unknown")

    def to_dict(self) -> Dict:
        d = asdict(self)
        d.pop("extra", None)  # extra 可能是整条原始记录（含服务端字段），不落索引
        return d


@dataclass
class OOBCaseRecord:
    """一个 case 的持久档案：token → {case_id, finding_id, emitted_at, deadline, ...}。"""

    token: str
    case_id: str = ""
    finding_id: str = ""
    emitted_at: float = 0.0        # 登记（= finding 产出）时刻，墙钟
    deadline: float = 0.0          # emitted_at + 窗口
    case_state: str = "pending"    # pending → confirmed / expired
    registered: bool = False       # 通道注册成功（拿到域名/token）= 健康判据之一
    channel: str = ""              # provider（interactsh/webhook/dnslog/selfhost）
    channel_ref: str = ""          # 持久化的通道引用（域名或 webhook uuid），重启后复用
    callbacks: List["OBPCallback"] = field(default_factory=list)
    callback_count: int = 0
    source_keys: List[str] = field(default_factory=list)
    first_callback_at: float = 0.0

    @property
    def distinct_sources(self) -> int:
        """去重后的来源个数（>1 = 多来源，更强的证据；不是判定依据）。"""
        return len({s for s in (self.source_keys or []) if s})

    def is_expired(self, now: Optional[float] = None) -> bool:
        return (now if now is not None else time.time()) > float(self.deadline or 0.0)

    def to_dict(self) -> Dict:
        return {
            "token": self.token, "case_id": self.case_id,
            "finding_id": self.finding_id, "emitted_at": self.emitted_at,
            "deadline": self.deadline, "case_state": self.case_state,
            "registered": bool(self.registered), "channel": self.channel,
            "channel_ref": self.channel_ref,
            "callback_count": self.callback_count,
            "distinct_sources": self.distinct_sources,
            "first_callback_at": self.first_callback_at,
            "callbacks": [c.to_dict() for c in (self.callbacks or [])],
        }


def _oob_index_path() -> str:
    """索引落盘路径：<repo>/_runtime_cache/oob/index.jsonl（append-only）。"""
    root = os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))))
    return os.path.join(root, *_OOB_INDEX_RELPATH)


def _oob_persistent_window_s() -> float:
    """持久窗口秒数（settings.oob_persistent_window_s，默认 900）。

    显式属性读取（不走 getattr 兜底：漏声明时应当报错而不是静默取默认值，
    见 tests/test_core_imports.py 的棘轮守卫）；配置异常时才退化为 900。
    """
    try:
        from vulnclaw.config import settings as _st
        win = float(_st.oob_persistent_window_s)
    except Exception:  # noqa: BLE001 - 配置层异常时退化为安全默认（不改变既有行为）
        return 900.0
    return win if win > 0 else 900.0


def _append_oob_index_jsonl(rec: Dict, *, event: str = "register",
                            applied: bool = True) -> None:
    """append-only 追加一行（只 add，绝不重写/截断已有行）。写失败静默。

    两行范式：先 applied=False（半写行，进程崩溃即被重建逻辑忽略）→ 再 applied=True
    （真源）。重建只认「最后一段连续的 applied=True 行」，见 _rebuild_oob_index。
    """
    try:
        path = _oob_index_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        row = {"event": event, "applied": bool(applied), "at": time.time()}
        row.update(rec)          # rec 里不含 applied/event/at ⇒ 不会覆盖上面两个键
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    except OSError as exc:
        logger.debug(f"OOB 索引落盘失败（忽略）: {exc}")


def _merge_callback(rec: "OOBCaseRecord", cb: Dict) -> bool:
    """把一条回调并进 case。**同 token 多次回调 ⇒ 计数 +1，但仍只有一条 case**。

    去重键 = (token, protocol, time, from_addr, raw_protocol)（与 A1.4 审计链同一口径，
    防同一回调被多轮 poll 重复计入）。返回 True = 新回调（计数 +1），False = 重复。
    """
    key = (str(cb.get("token") or rec.token).strip().lower(),
           str(cb.get("protocol") or ""), str(cb.get("time") or ""),
           str(cb.get("from_addr") or ""), str(cb.get("raw_protocol") or "")[:200])
    for prior in (rec.callbacks or []):
        if (prior.token, prior.protocol, prior.time, prior.from_addr,
                (prior.raw_protocol or "")[:200]) == key:
            return False
    one = OBPCallback(
        token=key[0], case_id=str(cb.get("case_id") or rec.case_id or ""),
        finding_id=str(cb.get("finding_id") or rec.finding_id or ""),
        protocol=key[1], time=key[2], from_addr=key[3],
        user_agent=str(cb.get("user_agent") or ""), raw_protocol=key[4],
        channel=str(cb.get("channel") or rec.channel or ""),
        at=float(cb.get("at") or 0.0),
    )
    rec.callbacks = list(rec.callbacks or []) + [one]
    rec.callback_count = len(rec.callbacks)
    src = one.source_key
    if src not in (rec.source_keys or []):
        rec.source_keys = list(rec.source_keys or []) + [src]
    if not rec.first_callback_at:
        rec.first_callback_at = float(one.at or time.time())
    rec.case_state = OOBCaseOutcome.CONFIRMED
    return True


def _apply_index_row(idx: Dict[str, "OOBCaseRecord"], row: Dict) -> None:
    """把一行索引记录合并进内存索引（register 行建/更新 case，callback 行累加去重）。"""
    token = str(row.get("token") or "").strip().lower()
    if not token:
        return
    rec = idx.get(token)
    if rec is None:
        rec = OOBCaseRecord(token=token)
        idx[token] = rec
    if str(row.get("event") or "register") == "callback":
        cb = row.get("callback")
        if isinstance(cb, dict):
            _merge_callback(rec, cb)
        return
    rec.case_id = str(row.get("case_id") or rec.case_id or "")
    rec.finding_id = str(row.get("finding_id") or rec.finding_id or "")
    rec.emitted_at = float(row.get("emitted_at") or rec.emitted_at or 0.0)
    rec.deadline = float(row.get("deadline") or rec.deadline or 0.0)
    rec.case_state = str(row.get("case_state") or rec.case_state or "pending")
    rec.registered = bool(row.get("registered", rec.registered))
    rec.channel = str(row.get("channel") or rec.channel or "")
    rec.channel_ref = str(row.get("channel_ref") or rec.channel_ref or "")
    extra = row.get("callbacks")
    if isinstance(extra, list):
        for cb in extra:
            if isinstance(cb, dict):
                _merge_callback(rec, cb)


def _rebuild_oob_index() -> int:
    """启动时从索引文件重建内存索引（重启不丢）。返回重建出的 case 条数。

    **只认最后一段连续的 applied=True 行**：寄存器每轮先写 applied=False 再写
    applied=True，崩溃会留下半写行；若把整文件按行回放，同一 token 先后两次 emit
    会把较早的 A 重新应用回来（P2 前缀被还原成 P1），让已确认的 case 退化。
    """
    global _OOB_INDEX_LOADED
    idx: Dict[str, "OOBCaseRecord"] = {}
    rows: List[Dict] = []
    try:
        with open(_oob_index_path(), "r", encoding="utf-8", errors="replace") as f:
            for raw in f:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    row = json.loads(raw)
                except (ValueError, TypeError):
                    continue
                if isinstance(row, dict):
                    rows.append(row)
    except OSError:
        rows = []
    # 只有最后一条可能是半写对：若文件**末尾**行还是 applied=False，说明这对记录
    # 没写完（崩溃）⇒ 该次登记/回调**未提交**，整行忽略。
    # 换言之：半写行不得把较早的已提交状态拉回来
    # （比如把已 confirmed 的 case 拉回 pending）。中间位置的
    # applied=False 行是完整快照（含完整快照），按文件顺序回放即可
    # ——回放的最终状态由**最后一条已提交的行**决定。
    if rows and not rows[-1].get("applied"):
        rows = rows[:-1]
    for row in rows:
        _apply_index_row(idx, row)
    with OOB_INDEX_LOCK:
        _OOB_INDEX.clear()
        _OOB_INDEX.update(idx)
        _OOB_INDEX_LOADED = True
        return len(_OOB_INDEX)


def _ensure_oob_index_loaded() -> None:
    """首次访问时从磁盘重建内存索引（只做一次；调用方须持 OOB_INDEX_LOCK）。"""
    global _OOB_INDEX_LOADED
    if _OOB_INDEX_LOADED:
        return
    _OOB_INDEX_LOADED = True     # 先置位：重建过程本身不得递归
    _rebuild_oob_index()


def reload_oob_index() -> int:
    """丢弃内存索引并重读磁盘（等价于「进程重启后重建」），返回索引条数。

    真实重启时不需要调用它：新进程首次访问会自动加载。这里给测试/诊断用。
    """
    global _OOB_INDEX_LOADED
    with OOB_INDEX_LOCK:
        _OOB_INDEX.clear()
        _OOB_INDEX_LOADED = False
    return _rebuild_oob_index()


def reset_oob_persistent_index(*, remove_file: bool = False) -> None:
    """清空内存索引（remove_file=True 时同时删掉索引文件）。**测试隔离用**。

    刻意**不**挂在 reset_oob_breaker()（扫描开场）上：持久索引是「跨任务/跨重启」的
    真源，扫描开场清空它就等于把延迟投递的回调全部丢掉 —— 正是本层要修的问题。
    """
    global _OOB_INDEX_LOADED
    with OOB_INDEX_LOCK:
        _OOB_INDEX.clear()
        _OOB_INDEX_LOADED = True     # 视为「已加载」：不自动从磁盘回灌
    if remove_file:
        try:
            os.remove(_oob_index_path())
        except OSError:
            pass


def register_case(token: str, case_id: str = "", finding_id: str = "",
                  *, window_s: Optional[float] = None, channel: str = "",
                  channel_ref: str = "", registered: bool = True) -> Optional["OOBCaseRecord"]:
    """T1：登记 callback_token → {case_id, finding_id, emitted_at, deadline}。

    幂等：同 token 重复登记复用既有记录并补齐 case_id/finding_id，窗口按「至少从现在起
    window_s」延长（不缩短）。空 token 返回 None（fail-closed：没有 token 就没有索引键）。

    channel_ref：通道引用（域名 或 webhook.site 的 uuid），落盘后**重启仍能继续查同一条
    通道** —— 这是「延迟回调跨重启」的另一半（只有 token 没有通道，重启后就无处可查）。
    落盘两行（applied=False/True），append-only。
    """
    tok = str(token or "").strip().lower()
    if not tok:
        return None
    now = time.time()
    win = float(window_s) if (window_s and float(window_s) > 0) else _oob_persistent_window_s()
    with OOB_INDEX_LOCK:
        _ensure_oob_index_loaded()
        rec = _OOB_INDEX.get(tok)
        if rec is None:
            rec = OOBCaseRecord(token=tok)
            _OOB_INDEX[tok] = rec
        elif rec.case_id and case_id and rec.case_id != str(case_id):
            # 同一 token 指向不同 case ⇒ 关联完整性事故（历史回调会被错绑到新 case）。
            # 与 register_injection 的「同 token 不同注入点」同一条铁律：宁可漏判，不可错判。
            logger.warning(f"[OOB] 拒绝 token 复用（同一 token 指向不同 case）: {tok}")
            return None
        if case_id:
            rec.case_id = str(case_id)
        if finding_id:
            rec.finding_id = str(finding_id)
        if channel:
            rec.channel = str(channel)
        if channel_ref:
            rec.channel_ref = str(channel_ref)
        rec.registered = bool(registered)
        if not rec.emitted_at:
            rec.emitted_at = now
        rec.deadline = max(float(rec.deadline or 0.0), now + win)
        payload = rec.to_dict()
        _append_oob_index_jsonl(payload, event="register", applied=False)
        _append_oob_index_jsonl(payload, event="register", applied=True)
        return rec


def lookup(token: str) -> Optional["OOBCaseRecord"]:
    """T1：按 token 取回 case 记录（未登记返回 None，**不猜**）。"""
    tok = str(token or "").strip().lower()
    if not tok:
        return None
    with OOB_INDEX_LOCK:
        _ensure_oob_index_loaded()
        return _OOB_INDEX.get(tok)


def expire_stale() -> List[str]:
    """T1：把已过窗口且未确认的 case 标 expired；返回本次新过期的 token 列表。

    **只标状态、不改判定**：过期在 T3 里是 inconclusive: window_expired，
    绝不是「没漏洞」；已 confirmed 的 case 永不被过期覆盖（判据 1 优先）。
    """
    now = time.time()
    flipped: List[str] = []
    with OOB_INDEX_LOCK:
        _ensure_oob_index_loaded()
        for tok, rec in _OOB_INDEX.items():
            if rec.case_state in (OOBCaseOutcome.CONFIRMED, "expired"):
                continue
            if rec.is_expired(now):
                rec.case_state = "expired"
                flipped.append(tok)
                payload = rec.to_dict()
                _append_oob_index_jsonl(payload, event="expire", applied=False)
                _append_oob_index_jsonl(payload, event="expire", applied=True)
    return flipped


def pending_cases(*, include_expired: bool = True,
                  include_confirmed: bool = False) -> List["OOBCaseRecord"]:
    """T1：尚未闭环的 case 列表（默认排除 confirmed，可含已过期）。

    只读查询，**不**调用 expire_stale()（不产生副作用）；是否过期由 is_expired() 现算。
    """
    now = time.time()
    with OOB_INDEX_LOCK:
        _ensure_oob_index_loaded()
        out = []
        for rec in _OOB_INDEX.values():
            if rec.case_state == OOBCaseOutcome.CONFIRMED and not include_confirmed:
                continue
            if not include_expired and rec.is_expired(now):
                continue
            out.append(rec)
        return out


def oob_index_size() -> int:
    """索引里当前登记的 case 条数。"""
    with OOB_INDEX_LOCK:
        _ensure_oob_index_loaded()
        return len(_OOB_INDEX)


def _token_from_url_path(url: str) -> str:
    """URL → token：**uuid 之后的第一段**为权威判定（与 OOBChannel._poll_webhook 同口径）。

    这条口径本身就是「区分目标发起 vs 中继自身产物」的判据：webhook.site 的 uuid 是我们
    自己申请的，我们查询它记录的接口（/token/<uuid>/requests）在服务端同样留痕，但
    「uuid 之后的第一段」是 requests，不是任何注入 token ⇒ 匹配不到任何 case。
    无 uuid 结构时退化为「路径第一段」，仍是精确匹配、不做子串猜测。
    """
    text = str(url or "").strip()
    if not text:
        return ""
    path = text.split("?", 1)[0].split("#", 1)[0]
    if "://" in path:
        segs = [s for s in path.split("://", 1)[1].split("/") if s]
        tail = segs[1:] if segs else []
    else:
        segs = [s for s in path.split("/") if s]
        tail = segs[1:] if (segs and ("." in segs[0] or ":" in segs[0])) else segs
    uuid_like = next((s for s in tail
                      if re.match(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-", s)), "")
    if uuid_like:
        after = tail[tail.index(uuid_like) + 1:]
        return str(after[0]).strip().lower() if after else ""
    return str(tail[0]).strip().lower() if tail else ""


def _token_from_callback_event(event) -> str:
    """从回调对象/字典/URL 里取出 token（**只当索引键用**，不产生任何证据语义）。"""
    if isinstance(event, (OOBInteraction, OBPCallback)):
        return str(getattr(event, "token", "") or "").strip().lower()
    if isinstance(event, str):
        text = event.strip()
        if "://" in text or text.startswith("/"):
            return _token_from_url_path(text)
        return text.lower() if re.match(r"^[A-Za-z0-9_-]{8,64}$", text) else ""
    if isinstance(event, dict):
        raw = str(event.get("token") or "").strip().lower()
        if raw:
            return raw
        return _token_from_url_path(str(event.get("url") or event.get("path") or ""))
    return ""


def _extract_user_agent(it: "OOBInteraction") -> str:
    """从回调原始记录里取 UA（webhook.site 记录带 headers；取不到返回空串）。"""
    extra = getattr(it, "extra", None) or {}
    if not isinstance(extra, dict):
        return ""
    headers = extra.get("headers")
    if isinstance(headers, dict):
        for k, v in headers.items():
            if str(k).lower() in ("user-agent", "user_agent"):
                return str(v or "")[:300]
    ua = extra.get("user_agent")
    return str(ua)[:300] if ua else ""


def match_callback(event) -> Optional[str]:
    """T2：把一条回调匹配到 case_id；**找不到匹配返回 None（绝不猜）**。

    接受的形态：OOBInteraction / OBPCallback / 含 url|token 的 dict / URL 字符串。
    · OOBInteraction 是通道真实返回的回调对象 ⇒ 匹配成功时**同时**喂进索引（等价于
      「这条回调到了」），因此调用方只调 match_callback 也能闭环；
    · dict / 字符串**只做查找**，不写任何证据（响应体文本或人工构造的数据永远不构成证据）；
    · 精确相等是唯一判据（大小写归一），绝无子串/前缀匹配。
    """
    tok = _token_from_callback_event(event)
    if not tok:
        return None
    with OOB_INDEX_LOCK:
        _ensure_oob_index_loaded()
        rec = _OOB_INDEX.get(tok)
    if rec is None:
        return None
    if isinstance(event, OOBInteraction):
        ingest_interactions([event])
    return rec.case_id


def ingest_interactions(items, *, channel: str = "") -> int:
    """T2：把回调对象批量喂进索引，返回**新**回调条数（重复回调返回 0）。

    只在 OOBChannel.record_interactions（poll 落审计链的同一点）自动被调用，调用方
    无需改任何代码；未登记的 token 一律跳过（fail-closed：不替任何 case 猜回调）。
    """
    n = 0
    for it in (items or []):
        if not isinstance(it, OOBInteraction):
            continue
        tok = str(it.token or "").strip().lower()
        if not tok:
            continue
        cb = {"token": tok, "protocol": str(it.protocol or ""),
              "time": str(it.time or ""), "from_addr": str(it.from_addr or ""),
              "user_agent": _extract_user_agent(it),
              "raw_protocol": str(it.raw_protocol or "")[:200],
              "channel": str(channel or it.channel or "")}
        with OOB_INDEX_LOCK:
            _ensure_oob_index_loaded()
            rec = _OOB_INDEX.get(tok)
            if rec is None:
                continue
            if not _merge_callback(rec, cb):
                continue
            n += 1
            _append_oob_index_jsonl({"token": tok, "case_id": rec.case_id,
                                     "callback": cb}, event="callback", applied=False)
            _append_oob_index_jsonl({"token": tok, "case_id": rec.case_id,
                                     "callback": cb}, event="callback", applied=True)
    return n


def observed_interactions(case_id: str) -> List["OOBInteraction"]:
    """T3 判据 1 的回调真源：该 case 名下 token 的回调对象列表（空 = 没有匹配回调）。

    来源优先级：① 进程内审计链 get_oob_audit(token)（poll 每次都会落链）；
    ② 索引里记下的回调对象（重启后内存链为空时，用它作证 —— 它本身就是回调对象的
    序列化形态，不是猜）。刻意**不**发起网络轮询：判定层不做 IO。
    """
    cid = str(case_id or "")
    if not cid:
        return []
    with OOB_INDEX_LOCK:
        _ensure_oob_index_loaded()
        rec = next((r for r in _OOB_INDEX.values() if r.case_id == cid), None)
    if rec is None:
        return []
    hits = [it for it in get_oob_audit(rec.token)
            if it.token and it.token.lower() == rec.token]
    if hits:
        return hits
    return [OOBInteraction(token=c.token, protocol=c.protocol or "http",
                           tag=c.protocol or "http", time=c.time,
                           from_addr=c.from_addr, raw_protocol=c.raw_protocol,
                           extra={"source": "persistent_index"},
                           channel=c.channel or rec.channel)
            for c in (rec.callbacks or [])]


def channel_health(rec: "OOBCaseRecord") -> str:
    """通道健康度（T3 判据 2/3）：健康 ⇒ inconclusive；不健康 ⇒ blocked: channel_unavailable。

    不健康 = 通道级熔断中（连续申请失败触发）**或**该 case 注册时没拿到域名/token。
    这两种情况下「窗口内没有回调」是「我们没测」，**不是**「目标没回连」——
    绝不能写成未确认之外的任何结论（连 inconclusive 都不够，必须显式标 blocked）。
    """
    try:
        down = bool(is_channel_down())
    except Exception:  # noqa: BLE001 - 熔断器异常按「未知」，退化为不健康（宁可说没测到）
        down = True
    if down or not bool(getattr(rec, "registered", False)):
        return OOBCaseOutcome.BLOCKED_CHANNEL_UNAVAILABLE
    return OOBCaseOutcome.INCONCLUSIVE


def case_outcome(case_id: str) -> str:
    """T3：三终态判定（**绝不返回 refuted**），判定条件见本段顶部注释块。"""
    cid = str(case_id or "")
    if not cid:
        return OOBCaseOutcome.INCONCLUSIVE
    if observed_interactions(cid):        # 判据 1：真回调 ⇒ confirmed
        return OOBCaseOutcome.CONFIRMED
    with OOB_INDEX_LOCK:
        _ensure_oob_index_loaded()
        rec = next((r for r in _OOB_INDEX.values() if r.case_id == cid), None)
    if rec is None:                       # 判据 5：没有记录 ⇒ inconclusive（不是证据）
        return OOBCaseOutcome.INCONCLUSIVE
    if rec.is_expired():                  # 判据 4：窗口已过 ⇒ 过期（不是「没漏洞」）
        return OOBCaseOutcome.INCONCLUSIVE_EXPIRED
    return channel_health(rec)            # 判据 2 / 3


# ----------------------------------------------------------
# T4：持久后台监听（窗口内定期 poll；可取消；**默认不自动启动**）
# ----------------------------------------------------------
async def _oob_watch_poll_once(channel=None) -> int:
    """一轮轮询：**复用既有 OOBChannel.poll**（绝不新造第二套 OOB 实现）。

    通道状态按以下顺序恢复，**不发起任何新申请**（后台监听不改变通道选择）：
      ① 调用方传入的 channel（推荐：N 把已获域的通道实例传进来，避免重复申请/重复起
         常驻子进程）；② 进程内 _DOMAIN_CACHE；③ case 索引里持久化的 channel_ref
         （重启后仍能继续查同一个通道，例如 webhook.site 的 uuid）。
    三者都没有 ⇒ 本轮空转返回 0，绝不偷偷去申请新通道。
    """
    pending = pending_cases(include_expired=False)
    if not pending:
        return 0
    provider = str(getattr(pending[0], "channel", "") or "")
    if not provider and len(_DOMAIN_CACHE) == 1:
        provider = next(iter(_DOMAIN_CACHE))
    if channel is not None:
        ch = channel
    else:
        ch = OOBChannel(provider=provider if provider in _OOB_PROVIDERS else "auto")
        ref = (str(getattr(pending[0], "channel_ref", "") or "")
               or str(_DOMAIN_CACHE.get(provider) or ""))
        if ref:
            ch._domain = ref
            ch._resolved_provider = provider or None
            if provider == "webhook":
                ch._wh_uuid = ref.split("/")[-1] or None
        elif provider == "interactsh":
            # 无注册 payload 文件 ⇒ 不空转、更不另起一个常驻订阅进程
            return 0
    return len(await ch.poll(timeout=10))


async def _oob_watch_loop(stop_event, poll_interval_s: float, max_rounds: int) -> None:
    """后台轮询主体：窗口内每 poll_interval_s 轮一次，命中即更新 case；可被 cancel。

    退出路径（全部落盘）：没有 pending case / 达到 max_rounds / stop_event 置位 /
    被 task.cancel()。**不阻止进程退出**：它只是一个 asyncio.Task，事件循环结束
    （asyncio.run 收尾或进程退出）时随之消失，不注册任何 atexit、不开非守护线程。
    """
    global _OOB_WATCH_TASK, _OOB_WATCH_STATS
    rounds = 0
    try:
        while not stop_event.is_set():
            if not pending_cases(include_expired=False):
                break
            try:
                await _oob_watch_poll_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - 后台轮询任何失败都不影响扫描
                logger.debug(f"[OOB] 持久监听轮询异常（忽略）: {exc}")
            rounds += 1
            _OOB_WATCH_STATS = {"rounds": rounds}
            if max_rounds and rounds >= max_rounds:
                break
            if not pending_cases(include_expired=False):
                break               # 命中即闭环 ⇒ 立刻收敛，不空转、不占事件循环
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=poll_interval_s)
            except asyncio.TimeoutError:
                continue
    finally:
        try:
            expire_stale()          # 退出前落盘最终状态（过期标记）
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[OOB] 持久监听收尾异常（忽略）: {exc}")
        if _OOB_WATCH_TASK is asyncio.current_task():
            _OOB_WATCH_TASK = None
        logger.debug(f"[OOB] 持久监听退出（rounds={rounds}）")


def start_persistent_watch(*, channel=None, poll_interval_s: float = 20.0,
                           timeout_s: Optional[float] = None,
                           max_rounds: int = 0) -> Optional[asyncio.Task]:
    """T4：启动后台持久监听；返回可取消的 asyncio.Task（幂等：已在跑则返回同一 task）。

    · 窗口内定期 poll（15–30s，默认 20s），命中即更新 case（回调 → confirmed）；
    · **默认不自动启动**：模块内没有任何自动调用点，只能被 oob_blind 契约显式调用；
    · **不阻止进程退出**（daemon 语义）：纯 asyncio.Task，事件循环结束即消失，
      退出前由 _oob_watch_loop 的 finally 落盘；
    · poll 间隔与轮次上限都从 settings.oob_persistent_window_s 推导，不新增配置项。
    """
    global _OOB_WATCH_TASK, _OOB_WATCH_STOP_EVENT
    if _OOB_WATCH_TASK is not None and not _OOB_WATCH_TASK.done():
        return _OOB_WATCH_TASK
    interval = min(30.0, max(15.0, float(poll_interval_s or 20.0)))
    stop_event = asyncio.Event()            # 绑定当前 loop（绝不缓存跨 loop 的 Event）
    _OOB_WATCH_STOP_EVENT = stop_event
    rounds = int(max_rounds or 0)
    if not rounds:
        span = float(timeout_s) if timeout_s else _oob_persistent_window_s()
        rounds = int(max(1, span / interval))
    task = asyncio.create_task(_oob_watch_loop(stop_event, interval, rounds))
    _OOB_WATCH_TASK = task
    _oob_watch_tasks.add(task)
    task.add_done_callback(_oob_watch_tasks.discard)
    logger.info(f"[OOB] 持久监听已启动（interval={interval:.0f}s rounds≈{rounds}，"
                f"pending={len(pending_cases(include_expired=False))}）")
    return task


async def stop_persistent_watch() -> bool:
    """T4：停止后台监听（置位停止事件 + cancel task + 等它收尾落盘）。幂等。

    返回 True = 本次真的停掉了一个在跑的监听；False = 本来就没在跑。
    """
    global _OOB_WATCH_TASK, _OOB_WATCH_STOP_EVENT
    task = _OOB_WATCH_TASK
    if task is None:
        return False
    if _OOB_WATCH_STOP_EVENT is not None:
        _OOB_WATCH_STOP_EVENT.set()
    if not task.done():
        task.cancel()
        try:
            await asyncio.wait({task})      # 等它跑完 finally；不 await task 以免吞掉自身取消
        except asyncio.CancelledError:
            raise
    _OOB_WATCH_TASK = None
    _OOB_WATCH_STOP_EVENT = None
    expire_stale()
    return True


def oob_watch_status() -> Dict:
    """持久监听状态（诊断用）：运行中 / 已跑轮次 / 待闭环 case 数 / 索引大小。"""
    task = _OOB_WATCH_TASK
    return {
        "running": bool(task is not None and not task.done()),
        "rounds": int(_OOB_WATCH_STATS.get("rounds", 0)),
        "pending": len(pending_cases(include_expired=False)),
        "index_size": oob_index_size(),
    }


__all__ = [
    "OOBChannel", "OOBInteraction", "make_oob_probe", "get_oob_audit",
    "get_oob_evidence", "validate_interactsh_server", "get_oob_diagnostics",
    "is_selfhost_active", "selfhost_authorities",
    "enable_local_oob", "local_oob_ldap_base", "local_oob_token_seen",
    "wait_local_oob", "local_oob_channel", "maybe_enable_local_oob_for_target",
    "record_oob_result", "is_oob_blocked", "reset_oob_breaker",
    "oob_state_snapshot", "target_key_from_url",
    # 确定性 token 关联 + 带外实锤确认态（每次注入一个不可猜 token，回调精确匹配）
    "OOBInjection", "register_injection", "get_injection",
    "injections_for_finding", "correlate_interaction", "correlate_hits",
    "reset_injections", "injection_count", "oob_confirm_finding",
    # 端点身份表（跨进程持久化）：判据层用它区分"自己的监听器"与"目标内网服务"
    "register_scanner_own_endpoint", "persisted_scanner_own_endpoints",
    "all_scanner_own_endpoints",
    # T1-T4: persistent case<->callback index (cross-task, restart-safe)
    "OOBCaseOutcome", "OBPCallback", "OOBCaseRecord",
    "register_case", "lookup", "expire_stale", "pending_cases",
    "match_callback", "ingest_interactions", "observed_interactions",
    "case_outcome", "channel_health",
    "start_persistent_watch", "stop_persistent_watch", "oob_watch_status",
    "reload_oob_index", "reset_oob_persistent_index", "oob_index_size",
]