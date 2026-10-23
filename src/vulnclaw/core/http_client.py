# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/http_client.py
"""
HTTP 客户端单例管理 - 支持 HTTP/2（P0-1）

设计：
  - _SessionManager 单例：锁内双检，保证全局只有一个 httpx.AsyncClient（连接池复用）
  - httpx 可选后端：HTTP/2 优先；httpx 或 h2 未安装时 http2_enabled() 返回 False，调用方降级 aiohttp
  - 接口与 core.utils.async_get/async_post 兼容：(status, text, headers) 或 None

渐进式接入：
  - 默认关闭（settings.http2=False），仅 --http2 / env HTTP2=true 且依赖可用时启用
  - TLS 指纹与 aiohttp 不同，可能触发 WAF；故保持默认关闭，由用户显式开启
"""
import asyncio
import fnmatch
import ipaddress
import os
import socket
import threading
import time
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings

try:
    import httpx
    import h2  # noqa: F401  （HTTP/2 协议库，httpx http2=True 依赖它）
    HTTPX_AVAILABLE = True
except ImportError:  # pragma: no cover
    httpx = None
    HTTPX_AVAILABLE = False
    logger.info("ℹ️  httpx[http2] 未安装，HTTP/2 不可用（pip install httpx[http2] 可启用）")

#: httpx 缺失告警**只打一次**的标志（2026-10-06）。
#: 模块导入时已经打过一条 info；运行期若每次请求都打会刷屏，
#: 而完全不打又等于「静默失能」⇒ 只在首次真正走到降级路径时补一条 warning。
_HTTPX_MISSING_WARNED = False


class ScopeGuardError(Exception):
    """E5.1: 请求超出 allowed_scope 白名单，被 HTTP 客户端层硬拦截。"""


def _normalize_scope_entry(entry: str) -> str:
    """白名单条目归一化：`https://WWW.X.com/` / `.x.com` / `*.x.com` 统一成小写 host。

    2026-09-19：此前条目原样参与比较，用户写 `https://www.x.com/`（带协议/路径）或
    大写域名时永不命中 → E5 fail-closed 把全部请求拦掉（表现为"扫描什么都失败"）。
    CIDR 与精确 IP 原样保留；通配前缀 `*.` 与前置点语义等价（条目已命中自身+子域）。
    """
    e = str(entry or "").strip()
    if not e:
        return ""
    if "/" in e:
        try:
            import ipaddress as _ia
            _ia.ip_network(e, strict=False)
            return e
        except ValueError:
            pass  # 非 CIDR（域+路径形态）→ 继续剥协议与路径
    if "://" in e:
        e = e.split("://", 1)[1]
    e = e.lstrip("*.")
    e = e.split("/", 1)[0].split("?", 1)[0].strip().rstrip(".").lower()
    return e


def parse_scope() -> list:
    """解析 allowed_scope（逗号分隔条目：域名 / *.通配域 / CIDR / 精确 IP）。"""
    raw = str(settings.allowed_scope or "")
    return [e for e in (_normalize_scope_entry(s) for s in raw.split(",")) if e]


def _is_loopback_host(host: str) -> bool:
    """host 是否为回环（localhost / ::1 / 127.0.0.0/8）。"""
    h = (host or "").strip().lower().strip("[]")
    if not h:
        return False
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        import ipaddress as _ia
        return _ia.ip_address(h).is_loopback
    except ValueError:
        return False


def url_in_scope(url: str, scope_entries=None) -> bool:
    """越界判断：scope 未配置时放行（兼容旧行为）；配置后仅白名单命中才放行。

    域名规则：entry 命中自身与其所有子域（evil-example.com 不会被 example.com 命中；
    *.example.com 与 example.com 行为一致，.*为显式通配写法）。
    """
    if scope_entries is None:
        scope_entries = parse_scope()
    if not scope_entries:
        return True
    try:
        from urllib.parse import urlparse
        host = (urlparse(url).hostname or "").lower()  # host 大小写不敏感
    except Exception:  # noqa: BLE001
        return True
    if not host:
        return True
    # 回环地址一律放行（2026-09-30 修）：E5 守卫的目的是**合规**（不越界扫外部主机），
    # 而 127.0.0.0/8 / ::1 必然是**操作者本机**、不可能是第三方资产 ⇒ 拦它只会把项目
    # 自己的本地靶场链路整个废掉。实测：`.env` 配 ALLOWED_SCOPE=signup.ticketmaster.com
    # 时 `scripts/eval_prf.py` 72 个真值端点 **69 个探测失败**（ScopeGuardError 被
    # SpecRunner 吞成 status=0 ⇒ 计 request_errors ⇒ 端点记 ERR，Recall 变成假指标）；
    # `tests/conftest.py` 也只能靠手清 ALLOWED_SCOPE 绕开。
    # 与本文件 `check_ssrf` 的口径一致（"本工具主用途含内网/本地靶场"）。
    # ⚠️ 私网段（10/172.16/192.168）**不豁免** —— 那可能是第三方内网，仍需显式列入
    #    allowed_scope（已支持 CIDR，如 `10.0.0.0/8`）；对内的 SSRF 防护另有 SSRF_GUARD 专线。
    if _is_loopback_host(host):
        return True
    import ipaddress as _ia
    for entry in scope_entries:
        if not entry:
            continue
        if "/" in entry and _looks_like_cidr(entry, host):
            try:
                return _ia.ip_address(host) in _ia.ip_network(entry, strict=False)
            except ValueError:
                continue
        base = entry[2:] if entry.startswith("*.") else entry
        if host == base or host.endswith("." + base):
            return True
    return False


def _looks_like_cidr(entry: str, host: str) -> bool:
    """entry 形如 10.0.0.0/8 时按 CIDR 处理；若是域+斜杠路径则按域匹配。"""
    try:
        import ipaddress as _ia
        _ia.ip_address(host)
    except ValueError:
        return False
    return True


async def _scope_guard(request) -> None:
    """httpx event_hooks.request 守卫：白名单外的请求直接 raise 拦截（不可被 LLM 绕过）。"""
    if not settings.allowed_scope:
        return
    url = str(request.url)
    if not url.startswith(("http://", "https://")):
        return
    if not url_in_scope(url):
        raise ScopeGuardError(f"E5 越界请求被 HTTP 客户端层拦截（超出 allowed_scope）: {url}")


# ============================================================
# 出站白名单 + 平台级 SSRF/DNS-rebinding 防护（工作流8）
#   三类防护默认均为 off，绝不改变现有扫描行为。
# ============================================================

# 压缩炸弹阈值（模块级，可用环境变量覆盖）
MAX_RESPONSE_BYTES = int(os.environ.get("MAX_RESPONSE_BYTES", str(64 * 1024 * 1024)))
MAX_COMPRESSION_RATIO = int(os.environ.get("MAX_COMPRESSION_RATIO", "1000"))


class EgressBlockError(Exception):
    """出站 host 不在 EGRESS_ALLOWLIST 白名单内，被 HTTP 客户端层拦截。"""


class SSRFGuardError(Exception):
    """平台级 SSRF / DNS-rebinding 防护拦截。"""


# DNS-rebinding 钉住表：host -> **判定放行时**解析到的 IP 元组。
#   写：`check_ssrf`（判定放行之前钉住）；读：`verify_ssrf_resolution_pin`（发送前复解析比对）。
_resolve_lock = threading.Lock()
_first_resolved: Dict[str, Tuple[str, ...]] = {}
#: 与 `_first_resolved` 同键的**钉住时刻**（`time.monotonic()`），TTL 上界用。
#: 拆成两个 dict 而不是把值改成 `(时刻, IP)` 元组，是为了让既有夹具
#: `tests/test_egress_ssrf_guard.py:33` 的 `monkeypatch.setattr(http_client,
#: "_first_resolved", {})` 语义**一字不变**（它重置的是"钉住内容"，与时刻无关）。
_first_resolved_ts: Dict[str, float] = {}

#: 钉住结果的 TTL（秒）—— **上界闸之一**。选 30s 的理由：
#:   · 钉住的用途只有一个：覆盖 `check_ssrf` 判定放行 → 内核真正 connect 之间的
#:     TOCTOU 窗口。该窗口在本平台的量级是**亚秒级**（同一协程内 check_ssrf 之后
#:     立刻 await 发送）⇒ 30s 覆盖它绰绰有余。
#:   · 不能取长：钉住项永不过期就是"表无界增长"的一半（另一半是条目数）。大范围扫描
#:     会见过上万 host，过期即出清才能让上界真正生效。
#:   · 不能取短到"每请求必过期"：那样跨请求的解析变更再也判不出来（`check_ssrf`
#:     既有的 rebinding 语义会失效）。
_SSRF_PIN_TTL_S = 30.0

#: 钉住表的条目数上界 —— **上界闸之二**。1024 与 `_SessionManager` 连接池
#: （`HTTP_POOL_LIMIT`）同量级；单条 = host 字符串 + 短 IP 元组（几十字节）
#: ⇒ 上限约几十 KB。超限按**插入顺序**淘汰最旧条目（dict 保序，无额外结构）。
_SSRF_PIN_MAX = 1024


def _parse_host(url: str) -> str:
    try:
        host = (urlparse(url).hostname or "").strip().lower()
        return host.lstrip("[").rstrip("]") if host else ""
    except Exception:  # noqa: BLE001
        return ""


def check_egress(url: str) -> None:
    """出站白名单：EGRESS_ALLOWLIST 非空且 host 不匹配 → 拒绝（记 warning）。

    默认（配置为空）放行一切，保持现有扫描行为。
    """
    raw = str(settings.egress_allowlist or "").strip()
    entries = [e.strip() for e in raw.split(",") if e.strip()]
    if not entries:
        return  # 默认放开
    if not url.lower().startswith(("http://", "https://")):
        return
    host = _parse_host(url)
    if not host:
        return
    for entry in entries:
        if fnmatch.fnmatch(host, entry):
            return
    logger.warning(f"🛡️ 出站白名单拦截（EGRESS_ALLOWLIST）: {url}")
    raise EgressBlockError(f"出站 host 不在 EGRESS_ALLOWLIST 内: {host}")


def _parse_allow_networks(allow_raw: str) -> list:
    nets = []
    for a in [x.strip() for x in allow_raw.split(",") if x.strip()]:
        try:
            nets.append(ipaddress.ip_network(a, strict=False))
        except ValueError:
            try:
                nets.append(ipaddress.ip_network(a))
            except ValueError:
                continue
    return nets


def _is_restricted_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_loopback or addr.is_private or addr.is_link_local


_TRUTHY_VALUES = frozenset({"1", "true", "yes", "on", "enable", "enabled"})


def _truthy(value) -> bool:
    """把配置值解析为开关真值：接受 1/true/yes/on（大小写不敏感）。

    背景：早期实现只判 `str(x) != "1"`，用户按直觉配 `SSRF_GUARD=true` 或 `=on`
    会**静默不生效** —— 安全开关以"用户以为开了、实际没开"的方式失效，是比
    "直接报错"更危险的失效方向，故这里统一收口为真值解析。
    """
    return str(value if value is not None else "").strip().lower() in _TRUTHY_VALUES


def _resolve_ips(host: str) -> Optional[Tuple[str, ...]]:
    """解析 host 的**全部唯一 IP**（保留解析顺序）；解析失败返回 None。

    唯一实现点：`check_ssrf`（判定放行时钉住）与 `verify_ssrf_resolution_pin`
    （发送前复解析比对）都走这里 —— 本仓不允许出现第二套解析/判定实现。
    """
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return None  # 解析失败放行，交由连接层处理（与既有口径一致）
    ips: list = []
    for res in infos:
        addr = str(res[4][0])
        if addr not in ips:
            ips.append(addr)
    return tuple(ips)


def _evict_stale_pins(now: float) -> None:
    """清掉过期钉住项（调用方必须已持 `_resolve_lock`）。"""
    stale = [h for h, ts in _first_resolved_ts.items() if (now - ts) > _SSRF_PIN_TTL_S]
    for host in stale:
        _first_resolved.pop(host, None)
        _first_resolved_ts.pop(host, None)


def _pin_resolution(host: str, ips: Tuple[str, ...]) -> None:
    """钉住 host 本次解析结果（TTL + 条目数双上界；自己加锁，勿在锁内调用）。"""
    now = time.monotonic()
    with _resolve_lock:
        _evict_stale_pins(now)
        _first_resolved.pop(host, None)  # 重插 ⇒ 挪到"最新"位置（保序淘汰才准确）
        _first_resolved[host] = ips
        _first_resolved_ts[host] = now
        while len(_first_resolved) > _SSRF_PIN_MAX:
            oldest = next(iter(_first_resolved))
            _first_resolved.pop(oldest, None)
            _first_resolved_ts.pop(oldest, None)


def _pinned_ips(host: str) -> Optional[Tuple[str, ...]]:
    """取回 host 的有效钉住结果；无钉住或已过期 ⇒ None（顺手清掉过期项）。"""
    now = time.monotonic()
    with _resolve_lock:
        ips = _first_resolved.get(host)
        ts = _first_resolved_ts.get(host)
        if ips is None or ts is None or (now - ts) > _SSRF_PIN_TTL_S:
            _first_resolved.pop(host, None)
            _first_resolved_ts.pop(host, None)
            return None
        return ips


def reset_ssrf_pin_cache() -> None:
    """清空钉住表（测试隔离 / 操作员手动失效；**就地 clear**，不换对象）。"""
    with _resolve_lock:
        _first_resolved.clear()
        _first_resolved_ts.clear()


def check_ssrf(url: str) -> None:
    """平台级 SSRF/DNS-rebinding 防护：SSRF_GUARD 为真值时启用。

    - 解析 host → 对每个解析 IP 判定 loopback/private/link-local，不在 SSRF_ALLOW_PRIVATE 内即拒绝。
    - DNS-rebinding：**判定放行之前把本次解析结果钉住**（`_first_resolved`，受
      `_SSRF_PIN_TTL_S`=30s 与 `_SSRF_PIN_MAX`=1024 条双上界约束），同 host 再次判定
      时解析不一致 → 拒绝；发送前另有 `verify_ssrf_resolution_pin` 复解析比对，把
      TOCTOU 窗口收窄到"钉住 → 复解析"这一段。
    默认关闭（见 settings.py 注释：**本工具主用途含内网/本地靶场，默认拦私网会废掉主链路**），
    开启用 SSRF_GUARD=1（或 true/yes/on）配合 SSRF_ALLOW_PRIVATE 放行授权网段。
    """
    if not _truthy(settings.ssrf_guard):
        return  # 默认关闭
    if not url.lower().startswith(("http://", "https://")):
        return
    host = _parse_host(url)
    if not host:
        return
    allow_nets = _parse_allow_networks(str(settings.ssrf_allow_private or ""))
    cur = _resolve_ips(host)
    if cur is None:
        return  # 解析失败放行，交由连接层处理
    # DNS-rebinding 一致性：与**钉住结果**比对，并把本次结果钉住。
    # ⚠️ 钉住必须发生在"判定放行"**之前**（发送前的复解析比对读的就是这一个钉住项）。
    prev = _pinned_ips(host)
    if prev is None:
        _pin_resolution(host, cur)
    elif cur != prev:
        logger.warning(f"🛡️ DNS-rebinding 检测（{host} 解析结果变化），已拒绝: {url}")
        raise SSRFGuardError(f"DNS-rebinding: {host} 解析结果不一致")
    # 私网判定
    for ip in cur:
        if _is_restricted_ip(ip) and not any(
            ipaddress.ip_address(ip) in n for n in allow_nets
        ):
            logger.warning(f"🛡️ SSRF 防护拦截私网地址 {ip}（不在 SSRF_ALLOW_PRIVATE 内）: {url}")
            raise SSRFGuardError(f"SSRF: {host} 解析到受保护地址 {ip}")


# ============================================================
# SSRF TOCTOU 收窄：判定时钉住 + 发送前复解析（工作流8 缺口 ③）
#   `check_ssrf` 在判定放行**之前**把该 host 的解析结果钉住（`_first_resolved`，
#   受 `_SSRF_PIN_TTL_S`=30s / `_SSRF_PIN_MAX`=1024 条双上界约束）；
#   `verify_ssrf_resolution_pin` 在**真正发出请求之前**复解析一次并与钉住结果比对，
#   不一致 ⇒ 按 SSRF 拦截（先落台账 kind="ssrf"、再抛 `SSRFGuardError`，与既有
#   出站收口 `except (EgressBlockError, SSRFGuardError)` 同型）。
#   默认（`SSRF_GUARD` 非真值）= 第一行直接 return ⇒ 零 DNS、零台账、零行为变化。
# ============================================================


def _ledger_ssrf(url: str, reason: str) -> None:
    """把"发送前复解析不一致"落进持久化台账（core/policy_ledger.py，kind="ssrf"）。

    契约与 `_ledger_kill` / `_ledger_budget` 逐字同款：**惰性 import** + 吞掉一切异常
    （治理层红线：记录失败绝不影响判定）。调用点在本函数**之后**才抛异常 ⇒ 记录一定先落。
    """
    try:
        from vulnclaw.core.policy_ledger import record_decision

        record_decision(
            kind="ssrf",
            subject=str(url),
            verdict="denied",
            reason=str(reason),
            mode="ssrf",
        )
    except Exception:  # noqa: BLE001 - 记录失败绝不影响判定（治理层红线）
        pass


def verify_ssrf_resolution_pin(url: str) -> None:
    """发送前复解析校验：与判定放行时**钉住**的解析结果不一致 ⇒ 按 SSRF 拦截。

    为什么需要（外部评审缺口 ③ 的 TOCTOU 面）：`check_ssrf` 的判定点离真正 connect
    还有一段距离，而 DNS 是**连接时**才被内核/客户端库重新解析的 ⇒"判定时解析到
    公网、连接时解析到私网"这一经典 rebinding 窗口，原实现（只比同 host 两次判定
    的解析结果）不覆盖。本函数把窗口收窄到"钉住 → 复解析"这一段：同一次请求内
    最多只多解析 **1** 次（判定 1 次 + 复解析 1 次）。

    约束（逐条显式声明，便于复核）：
      · **与 `check_ssrf` 同一开关**（`SSRF_GUARD` 真值解析）。默认关闭 ⇒ 本函数第一行
        就返回：零 DNS、零台账、零行为变化（默认配置下与改动前逐字节一致）。
      · 复用 `_resolve_ips` / `_pinned_ips` / `SSRFGuardError`，**不引入第二套判定实现**；
        钉住表受 `_SSRF_PIN_TTL_S`（30s）与 `_SSRF_PIN_MAX`（1024 条）双上界约束。
      · 拦下时**先落台账（kind="ssrf"）再抛** `SSRFGuardError`（httpx 出站收口既有
        `except (EgressBlockError, SSRFGuardError)` 直接接住 ⇒ 返回 None、未发出请求）。
      · 无钉住项（判定阶段未启用 / 钉住已过期）或复解析失败 ⇒ 放行，交由连接层
        （与 `check_ssrf` 的"解析失败放行"同口径）。

    调用点：出站收口 `_http2_request`，排在 kill → egress → ssrf → budget 四道闸
    **之后**、真正发出请求**之前**。
    """
    if not _truthy(settings.ssrf_guard):
        return  # 默认关闭（零行为变化；连 DNS 都不做）
    if not url.lower().startswith(("http://", "https://")):
        return
    host = _parse_host(url)
    if not host:
        return
    pinned = _pinned_ips(host)
    if pinned is None:
        return  # 没有钉住项可比对（判定阶段未启用或钉住已过期）
    cur = _resolve_ips(host)
    if cur is None:
        return  # 复解析失败放行（与判定阶段同口径）
    if cur != pinned:
        reason = ("SSRF: " + host + " 发送前复解析与判定时不一致"
                  "（钉住 " + ",".join(pinned) + " → 复解析 " + ",".join(cur) + "）")
        _ledger_ssrf(url, reason)
        logger.warning(f"🛡️ 发送前复解析不一致（DNS-rebinding TOCTOU），已拒绝: {url} — {reason}")
        raise SSRFGuardError(reason)


# ============================================================
# 操作员全局急停（kill switch）—— 出站收口的第一道闸
#   语义：`settings.kill_switch_file` 非空且该文件存在 ⇒ **立即**中止进行中的工作。
#   为什么是文件哨兵而不是 env：env 只在进程启动时读一次，而急停必须在**运行中**生效
#   （操作员敲一条 touch 就该停，不该重启进程）。
#   默认（配置为空串）= 不启用 ⇒ 零 stat、零 import、零行为变化。
# ============================================================

#: 急停哨兵的检查缓存有效期（秒）。**缓存策略与依据**：
#:   · 每次请求都 stat 磁盘是不可接受的（高 QPS 下每请求一次 syscall，且网络盘上
#:     `os.path.exists` 可能是毫秒级 ⇒ 直接拖慢出站收口）。
#:   · 这里用 **TTL 记忆化**：无论请求多密集，最多每 `_KILL_SWITCH_TTL_S` 秒 stat 一次
#:     （开销上界 = 1 次/秒，与 QPS 无关）。
#:   · 代价是急停生效有**上界延迟 = TTL = 1.0s**。选 1s 的理由：操作员急停是"秒级"
#:     响应需求，1s 的确定性上界足够；再小则退化成"接近每请求 stat"，失去缓存意义。
#:   · 测试可把它设为 0（= 每次真 stat）以去掉等待；`reset_kill_switch_cache()` 可显式失效。
_KILL_SWITCH_TTL_S = 1.0

_kill_lock = threading.Lock()
_kill_cache: Dict[str, Any] = {"path": None, "exists": False, "checked_at": 0.0}


class KillSwitchError(EgressBlockError):
    """操作员全局急停生效（KILL_SWITCH_FILE 指向的哨兵文件存在），出站被中止。

    与 `EgressBlockError` **同型（继承）**：既有 `except EgressBlockError` 的调用方
    无需改动即可拦住；异常名与文案都点明是**操作员急停**，不是目标侧错误。
    """


def reset_kill_switch_cache() -> None:
    """清空急停哨兵的检查缓存（测试与"操作员刚 touch 完"的即时生效场景）。"""
    with _kill_lock:
        _kill_cache.update({"path": None, "exists": False, "checked_at": 0.0})


def kill_switch_active() -> bool:
    """当前是否处于急停态（`kill_switch_file` 非空且文件存在）。

    未配置 ⇒ 恒 False（**不碰磁盘**）。已配置 ⇒ 走 TTL 缓存，最多每秒 stat 一次。
    """
    path = str(settings.kill_switch_file or "").strip()
    if not path:
        return False  # 默认：不启用（零行为变化，连 stat 都不做）
    now = time.monotonic()
    with _kill_lock:
        if (_kill_cache["path"] == path
                and (now - float(_kill_cache["checked_at"])) < _KILL_SWITCH_TTL_S):
            return bool(_kill_cache["exists"])
    try:
        exists = os.path.exists(path)
    except OSError:
        exists = False  # 路径不可读按"未触发"处理，绝不因哨兵读取失败中断扫描
    with _kill_lock:
        _kill_cache.update({"path": path, "exists": exists, "checked_at": time.monotonic()})
    return exists


def check_kill_switch(url: str = "") -> None:
    """出站收口的第一道闸：急停生效则**先落台账、再抛** KillSwitchError。

    调用点排在 check_egress / check_ssrf / check_request_budget **之前** —— 急停是
    操作员级中止，必须优先于一切策略判定，且**不得**消耗请求预算（被急停拦下的请求
    不计数，见 check_request_budget 的计数口径）。
    """
    if not kill_switch_active():
        return
    _ledger_kill(url)
    logger.warning(f"🛑 操作员急停生效（kill switch），已中止出站请求: {url}")
    raise KillSwitchError(
        f"操作员急停生效（KILL_SWITCH_FILE={settings.kill_switch_file}）: {url}"
    )


def _ledger_kill(url: str) -> None:
    """把"急停命中"落进持久化台账（kind="kill"）。

    契约同 `_ledger_budget` / `danger_guard._ledger_record`：惰性 import + 吞掉一切
    异常（记录失败绝不影响判定）。调用点在本函数**之后**才抛异常，故记录一定先落。
    """
    try:
        from vulnclaw.core.policy_ledger import record_decision

        record_decision(
            kind="kill",
            subject=str(url),
            verdict="denied",
            reason=f"操作员急停生效（KILL_SWITCH_FILE={settings.kill_switch_file}）",
            mode="kill",
        )
    except Exception:  # noqa: BLE001 - 记录失败绝不影响判定（治理层红线）
        pass


# ============================================================
# 单目标请求预算的**执行点**（httpx/HTTP-2 出站收口）
#   **硬禁用**（静态值 <= 0 且 HTTP_BUDGET_AUTO_ENABLED 关闭）= 不限 ⇒ 计数与判定都跳过；
#   静态值 <= 0 但分档开启 ⇒ 生效预算来自分档（300~80000），**照常计数**。
#   缺口来源（外部评审 ②）：该配置此前只在 aiohttp 主链路
#   （core/utils.py:2221 http_budget_exhausted / :2224 _count_http_request）有执行点，
#   httpx/HTTP-2 通道**完全没有** ⇒ 两条通道预算口径不一致，HTTP-2 路径可无上限地发。
# ============================================================


class BudgetExceededError(EgressBlockError):
    """单目标请求预算耗尽：该目标已达 http_max_requests_per_target，出站被拒。

    与 EgressBlockError **同型（继承）**：既有 except EgressBlockError 的调用方与
    _http2_request 的 except (EgressBlockError, SSRFGuardError) 无需改动即可拦住，
    同时异常名能一眼看出是"预算耗尽"，不是目标侧错误。
    """


def check_request_budget(url: str) -> None:
    """单目标请求预算执行点（httpx/HTTP-2 通道；与 aiohttp 链路**共用同一计数器**）。

    计数口径（**写死在此，别再改第二套**）：
      · **键 = host（仅 hostname，不含 scheme 与端口）**。理由：直接复用
        core/utils.py::_target_host 与既有 _HTTP_REQ_COUNT / http_budget_exhausted /
        effective_http_budget ⇒ 全平台只有**一份**预算状态，两条通道不各记各的；
        _target_host 只取 hostname，改成 scheme+host+port 会让既有生产计数与
        tests/conftest.py 的 reset_http_budget() 口径一起漂移。
      · **跨重定向不重复计数**：本函数在每次**逻辑请求**调用一次；httpx 内部跟随的 30x
        跳转不额外计数（与 aiohttp 链路 follow_redirects 记一次同口径）。
      · **不含被拦请求**：调用点排在 check_egress / check_ssrf **之后**，被那些闸门
        拦下的请求走不到这里；本函数内也是"先查预算、后计数" ⇒ 计数只代表"真正要发出去的请求"。
      · **自动分档模式下照常计数**（2026-10-20）：静态值 <= 0 只是"交给分档"，不是
        "不限"；生效预算 <= 0（分档关闭 + 静态值 <= 0）才是硬禁用，此时不计数。
      · **进程内**：与既有 _HTTP_REQ_COUNT 一样是模块级进程内字典，不跨进程；多进程/
        多机并发扫描时每个进程各计一份（既有设计的已知边界，本次未改动）。

    超预算 ⇒ **先落台账**（kind="budget"）**再抛** BudgetExceededError；台账自身异常
    由 record_decision 吞掉，绝不阻断判定（沿用既有契约）。
    """
    # 复用既有计数器与判定，绝不新建第二套预算状态（本仓"唯一真源"纪律）。
    from vulnclaw.core.utils import (
        _count_http_request,
        effective_http_budget,
        http_budget_exhausted,
    )

    # 口径统一（2026-10-20）：**先看生效预算，再看静态值**。
    # 旧写法在 http_max_requests_per_target <= 0 时直接 return，可该值 <= 0 在
    # HTTP_BUDGET_AUTO_ENABLED=true 时并不表示"不限"，而是"交给自动分档"
    # （effective_http_budget 会给出 300~80000 的真实上限）⇒ httpx 通道零计数，
    # 自动分档看到的用量偏小 ⇒ 预算判定滞后、饥饿判定失真。
    # 故：生效预算 <= 0 才是**明确硬禁用**（静态值 <= 0 且分档关闭）⇒ 不限且不计数；
    # 否则照常记账（与 aiohttp 主链路 utils.py::_count_http_request 同一本账）。
    limit = effective_http_budget(url)
    if limit <= 0:
        return  # 硬禁用：不限（零行为变化）
    if not http_budget_exhausted(url):
        _count_http_request(url)
        return
    _ledger_budget(url, limit)
    logger.warning(f"🛡️ 单目标请求预算耗尽（{limit}），已拒绝: {url}")
    raise BudgetExceededError(f"单目标请求预算耗尽（上限 {limit}）: {url}")


def _ledger_budget(url: str, budget: int) -> None:
    """把"预算耗尽"落进持久化台账（core/policy_ledger.py，kind="budget"）。

    与 core/danger_guard.py::_ledger_record 同款契约：**惰性 import** + 吞掉一切异常
    （治理层红线：记录失败绝不影响判定）。调用点在本函数**之后**才抛异常，故记录一定先落。
    """
    try:
        from vulnclaw.core.policy_ledger import record_decision

        record_decision(
            kind="budget",
            subject=str(url),
            verdict="denied",
            reason=f"单目标请求预算耗尽（上限 {budget}）",
            mode="budget",
        )
    except Exception:  # noqa: BLE001 - 记录失败绝不影响判定（治理层红线）
        pass


def _read_response_body(resp) -> bytes:
    """读取响应体并施加压缩炸弹/超大响应防护（单一执行点收口）。

    规则：
      1. Content-Length 头超上限 → 直接拒绝（记 warning，返回空）。
      2. 压缩类 content-encoding（gzip/deflate/br）解压后校验最终字节数上限，
         并以 Content-Length（压缩尺寸代理）计算压缩比：超限 → 截断到上限 + warning。
      3. 阈值内与原 resp.text 行为一致（不影响正常响应）。
    """
    headers = getattr(resp, "headers", None) or {}
    content_length = None
    if hasattr(headers, "get"):
        try:
            cl = headers.get("Content-Length")
            if cl:
                content_length = int(str(cl))
        except (TypeError, ValueError):
            content_length = None
    # 规则 1：Content-Length 已超上限 → 拒绝读取
    if content_length is not None and content_length > MAX_RESPONSE_BYTES:
        logger.warning(
            f"⚠️ 响应 Content-Length={content_length} 超过上限 {MAX_RESPONSE_BYTES} 字节，已拒绝读取"
        )
        return b""
    body = resp.content  # httpx 已自动解压 gzip/deflate/br
    if not isinstance(body, bytes):
        body = bytes(body or b"")
    if len(body) > MAX_RESPONSE_BYTES:
        logger.warning(f"⚠️ 响应体 {len(body)} 字节超过上限 {MAX_RESPONSE_BYTES}，已截断")
        return body[:MAX_RESPONSE_BYTES]
    # 规则 2：压缩类编码解压后校验压缩比
    enc = (headers.get("Content-Encoding") or "").lower() if hasattr(headers, "get") else ""
    if enc in ("gzip", "deflate", "br") and content_length:
        ratio = len(body) / max(content_length, 1)
        if ratio > MAX_COMPRESSION_RATIO:
            logger.warning(
                f"⚠️ 响应压缩比 {ratio:.0f}x 超过上限 {MAX_COMPRESSION_RATIO}x，已截断到 "
                f"{MAX_RESPONSE_BYTES} 字节"
            )
            return body[:MAX_RESPONSE_BYTES]
    return body


def _decode_body(body: bytes) -> str:
    try:
        return body.decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return str(body)


class _SessionManager:
    """httpx.AsyncClient 单例：锁内双检，避免并发重建连接。"""

    def __init__(self) -> None:
        self._client: Optional[Any] = None
        self._lock = asyncio.Lock()
        self._last_target: Optional[str] = None

    async def get_client(self, target: Optional[str] = None) -> Any:
        # fast path：已就绪则无锁直返
        if self._client is not None and not self._client.is_closed:
            return self._client
        async with self._lock:
            if self._client is None or self._client.is_closed:
                headers = {"User-Agent": settings.user_agent}
                limits = httpx.Limits(
                    max_connections=settings.http_pool_limit,
                    max_keepalive_connections=settings.http_pool_limit_per_host,
                )
                timeout = httpx.Timeout(
                    connect=settings.http_connect_timeout,
                    read=settings.timeout,
                    write=settings.http_write_timeout,
                    pool=settings.http_pool_timeout,
                )
                self._client = httpx.AsyncClient(
                    http2=True,
                    # 2026-10-04：原硬编码 verify=False（与 aiohttp ssl=False 保持一致）。
                    # 默认仍为 False（自签靶机是本项目主场景，改 True 会让内网靶机连不上），
                    # 但 VULNCLAW_TLS_VERIFY=1 可开启严格校验。
                    verify=bool(settings.tls_verify),
                    headers=headers,
                    limits=limits,
                    timeout=timeout,
                    event_hooks={"request": [_scope_guard]},
                )
                self._last_target = target
                logger.info("🚀 HTTP/2 客户端已初始化（httpx + 连接池）")
            return self._client

    async def close(self) -> None:
        async with self._lock:
            if self._client is not None and not self._client.is_closed:
                await self._client.aclose()
            self._client = None
            logger.info("🛑 HTTP/2 客户端已关闭")


_session_manager = _SessionManager()


def http2_enabled() -> bool:
    """HTTP/2 是否启用：需要 httpx+h2 可用 且 settings.http2=True。"""
    return bool(HTTPX_AVAILABLE and settings.http2)


def get_http2_manager() -> _SessionManager:
    """获取 HTTP/2 会话管理器单例。"""
    return _session_manager


async def http2_get(
    url: str,
    session=None,
    headers: Optional[Dict[str, str]] = None,
    timeout: Optional[float] = None,
    no_retry: bool = False,
    **kwargs: Any,
) -> Optional[Tuple[int, str, Dict[str, str]]]:
    """httpx GET，返回 (status, text, headers)，与 core.utils.async_get 兼容。"""
    return await _http2_request("GET", url, headers=headers, timeout=timeout, **kwargs)


async def http2_post(
    url: str,
    data=None,
    json=None,
    session=None,
    headers: Optional[Dict[str, str]] = None,
    timeout: Optional[float] = None,
    no_retry: bool = False,
    **kwargs: Any,
) -> Optional[Tuple[int, str, Dict[str, str]]]:
    """httpx POST，返回 (status, text, headers)，与 core.utils.async_post 兼容。"""
    return await _http2_request("POST", url, data=data, json=json, headers=headers, timeout=timeout, **kwargs)


async def _http2_request(
    method: str,
    url: str,
    data=None,
    json=None,
    headers: Optional[Dict[str, str]] = None,
    timeout: Optional[float] = None,
    **kwargs: Any,
) -> Optional[Tuple[int, str, Dict[str, str]]]:
    if not HTTPX_AVAILABLE:
        # 2026-10-06：原为裸 `return None`，属"✅ 型静默失能"同族。
        # 返回 None 与「请求真的失败」在上层**完全无法区分**
        # ⇒ httpx 缺失时整条 HTTP/2 路径静默失效，而日志里什么都没有。
        # 保留降级行为（httpx 是可选增强），但必须**说一次**（每次都打会刷屏）。
        #
        # ⚠️ 必须 `global`：本函数内有赋值，Python 会把它当局部变量 ⇒ 不加则
        #    UnboundLocalError（2026-10-06 实测踩到）。
        global _HTTPX_MISSING_WARNED
        if not _HTTPX_MISSING_WARNED:
            logger.warning(
                "⚠️ [HTTP2] httpx 未安装 ⇒ HTTP/2 路径已关闭，"
                "所有请求回退到 aiohttp（功能降级但不失败）。"
                "修复：pip install \"httpx[http2]\""
            )
            _HTTPX_MISSING_WARNED = True
        return None
    client = await _session_manager.get_client(url)
    # aiohttp -> httpx 参数映射
    redirect = bool(kwargs.pop("allow_redirects", True))
    req_kwargs: Dict[str, Any] = {"headers": headers or None}
    if data is not None:
        req_kwargs["data"] = data
    if json is not None:
        req_kwargs["json"] = json
    if "params" in kwargs:
        req_kwargs["params"] = kwargs.pop("params")
    if "cookies" in kwargs:
        req_kwargs["cookies"] = kwargs.pop("cookies")
    if "auth" in kwargs:
        req_kwargs["auth"] = kwargs.pop("auth")
    try:
        check_kill_switch(url)  # 操作员全局急停（KILL_SWITCH_FILE 非空且文件存在才启用）
        check_egress(url)  # 出站白名单（EGRESS_ALLOWLIST 非空才启用）
        check_ssrf(url)  # 平台级 SSRF/DNS-rebinding（SSRF_GUARD=1 才启用）
        check_request_budget(url)  # 单目标请求预算（HTTP_MAX_REQUESTS_PER_TARGET>0 才启用）
        verify_ssrf_resolution_pin(url)  # 发送前复解析：与判定时钉住结果不一致 ⇒ TOCTOU 拦截（SSRF_GUARD=1 才启用）
        resp = await client.request(method, url, follow_redirects=redirect, **req_kwargs)
        raw_body = _read_response_body(resp)  # 压缩炸弹/超大响应防护
        return resp.status_code, _decode_body(raw_body), dict(resp.headers)
    except KillSwitchError as exc:
        # 急停单独留痕（与预算/出站拦截区分）：操作员必须能在日志里一眼看出
        # "是我按的急停"，而不是"目标把我拦了"。传输层发送次数仍为 0（异常在发送前抛出）。
        logger.warning(f"🛑 操作员急停生效，请求已中止（未发出）: {url} — {exc}")
        return None
    except (EgressBlockError, SSRFGuardError) as exc:
        logger.warning(f"出站安全防护拦截请求 {url}: {exc}")
        return None
    except ScopeGuardError as exc:
        # E5 越界（`allowed_scope` 非空且 URL 不在白名单）**必须与「请求真的失败」可区分**。
        # 2026-10-13 修：此前这条异常落进下面 catch-all 的 `logger.debug`，
        # 而 debug 默认不输出 ⇒ 越界拦截在日志里**等于不存在**（本仓头号缺陷族
        # 「静默降级无痕迹」）。触发路径主要是**重定向落点**：起始 URL 已过
        # `utils.async_get` 的越界检查，但 302 后的落点只由本路径的
        # `event_hooks={"request": [_scope_guard]}` 拦（`_SessionManager.get_client`
        # :372 接线）⇒ 那正是最该留痕的一次拦截。
        # 口径与 `except (EgressBlockError, SSRFGuardError)` 对齐：返回 None 让调用方
        # 回退 aiohttp；**传输层发送次数仍为 0**（钩子在发送前抛出）。
        logger.warning(f"E5 越界请求在 HTTP/2 路径被拦截（未发出请求）: {url} — {exc}")
        return None
    except (httpx.TimeoutException, httpx.HTTPError) as exc:
        logger.debug(f"HTTP/2 {method} 请求错误 {url}: {exc}")
        return None
    except Exception as exc:  # 兜底：任何异常都返回 None，由调用方回退 aiohttp  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.debug(f"HTTP/2 {method} 请求异常 {url}: {exc}")
        return None


__all__ = [
    "HTTPX_AVAILABLE",
    "http2_enabled",
    "http2_get",
    "http2_post",
    "get_http2_manager",
    "check_egress",
    "check_ssrf",
    "verify_ssrf_resolution_pin",
    "reset_ssrf_pin_cache",
    "check_request_budget",
    "check_kill_switch",
    "kill_switch_active",
    "reset_kill_switch_cache",
    "BudgetExceededError",
    "KillSwitchError",
    "EgressBlockError",
    "SSRFGuardError",
    "MAX_RESPONSE_BYTES",
    "MAX_COMPRESSION_RATIO",
]
