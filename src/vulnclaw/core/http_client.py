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
    import h2  # noqa: F401 (HTTP/2 protocol library, httpx http2=True depends on it)
    HTTPX_AVAILABLE = True
except ImportError:  # pragma: no cover
    httpx = None
    HTTPX_AVAILABLE = False
    logger.info("ℹ️  httpx[http2] 未安装，HTTP/2 不可用（pip install httpx[http2] 可启用）")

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
            pass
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
        host = (urlparse(url).hostname or "").lower()
    except Exception:  # noqa: BLE001
        return True
    if not host:
        return True
    # Allow loopback addresses (fixed on 2026-09-30): The purpose of E5 guardian is **compliance** (not crossing boundary to scan external hosts)
    # While 127.0.0.0/8 / ::1 must be the **operator's local machine** and cannot be third-party assets ⇒ Blocking it will only disrupt the project
    # When `scripts/eval_prf.py` 72 true endpoints **69 failed to detect** (ScopeGuardError was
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
# ============================================================

MAX_RESPONSE_BYTES = int(os.environ.get("MAX_RESPONSE_BYTES", str(64 * 1024 * 1024)))
MAX_COMPRESSION_RATIO = int(os.environ.get("MAX_COMPRESSION_RATIO", "1000"))


class EgressBlockError(Exception):
    """出站 host 不在 EGRESS_ALLOWLIST 白名单内，被 HTTP 客户端层拦截。"""


class SSRFGuardError(Exception):
    """平台级 SSRF / DNS-rebinding 防护拦截。"""


_resolve_lock = threading.Lock()
_first_resolved: Dict[str, Tuple[str, ...]] = {}
_first_resolved_ts: Dict[str, float] = {}

_SSRF_PIN_TTL_S = 30.0

#: ⇒ Limit is about tens of KB. Exceeding the limit removes the oldest entries in order of insertion (dict preserves order, no additional structure).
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
        return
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
        return None  # Allow parsing failure and pass it to the connection layer (consistent with existing standards)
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
        _first_resolved.pop(host, None)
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
        return
    if not url.lower().startswith(("http://", "https://")):
        return
    host = _parse_host(url)
    if not host:
        return
    allow_nets = _parse_allow_networks(str(settings.ssrf_allow_private or ""))
    cur = _resolve_ips(host)
    if cur is None:
        return  # Allow parsing failure and pass it to the connection layer
    # ⚠️ The 'pin' must occur **before** 'determine to allow' (the re-parsing comparison before sending is this 'pin' item).
    prev = _pinned_ips(host)
    if prev is None:
        _pin_resolution(host, cur)
    elif cur != prev:
        logger.warning(f"🛡️ DNS-rebinding 检测（{host} 解析结果变化），已拒绝: {url}")
        raise SSRFGuardError(f"DNS-rebinding: {host} 解析结果不一致")
    for ip in cur:
        if _is_restricted_ip(ip) and not any(
            ipaddress.ip_address(ip) in n for n in allow_nets
        ):
            logger.warning(f"🛡️ SSRF 防护拦截私网地址 {ip}（不在 SSRF_ALLOW_PRIVATE 内）: {url}")
            raise SSRFGuardError(f"SSRF: {host} 解析到受保护地址 {ip}")


# ============================================================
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
    except Exception:  # noqa: BLE001 - Record failure does not affect the judgment (governance layer red line)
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
        return
    if not url.lower().startswith(("http://", "https://")):
        return
    host = _parse_host(url)
    if not host:
        return
    pinned = _pinned_ips(host)
    if pinned is None:
        return
    cur = _resolve_ips(host)
    if cur is None:
        return  # Allow re-parsing failure (consistent with the judgment stage)
    if cur != pinned:
        reason = ("SSRF: " + host + " 发送前复解析与判定时不一致"
                  "（钉住 " + ",".join(pinned) + " → 复解析 " + ",".join(cur) + "）")
        _ledger_ssrf(url, reason)
        logger.warning(f"🛡️ 发送前复解析不一致（DNS-rebinding TOCTOU），已拒绝: {url} — {reason}")
        raise SSRFGuardError(reason)


# ============================================================
# Why file sentinel instead of env: env is read only once at process startup, while emergency stop must take effect **in operation**
# ============================================================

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
        return False
    now = time.monotonic()
    with _kill_lock:
        if (_kill_cache["path"] == path
                and (now - float(_kill_cache["checked_at"])) < _KILL_SWITCH_TTL_S):
            return bool(_kill_cache["exists"])
    try:
        exists = os.path.exists(path)
    except OSError:
        exists = False  # Handle unreadable paths as 'not triggered', never interrupt scanning due to sentinel reading failure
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
    except Exception:  # noqa: BLE001 - Record failure does not affect judgment (governance red line)
        pass


# ============================================================
# **Hard disable** (static value <= 0 and HTTP_BUDGET_AUTO_ENABLED off) = unlimited ⇒ skip counting and judgment;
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
    from vulnclaw.core.utils import (
        _HTTP_FLOOR_COUNT,
        _count_http_request,
        _target_host,
        current_engine,
        effective_http_budget,
        http_budget_exhausted,
        is_core_attack_engine,
    )

    # Therefore, only when the effective budget <= 0 is it a clear **hard disable** (static value <= 0 and tiering off) ⇒ unlimited and no counting;
    # Otherwise, record as usual (same ledger as aiohttp main chain utils.py::_count_http_request).
    limit = effective_http_budget(url)
    if limit <= 0:
        return  # Hard disable: unlimited (zero behavioral change)
    _engine = current_engine()
    _floor_pass = bool(
        _engine
        and is_core_attack_engine(_engine)
        and http_budget_exhausted(url, None)
        and not http_budget_exhausted(url, _engine)
    )
    if not http_budget_exhausted(url, _engine):
        _count_http_request(url)
        if _floor_pass:
            _floor_host = _target_host(url)
            if _floor_host:
                _HTTP_FLOOR_COUNT[_floor_host] = (
                    _HTTP_FLOOR_COUNT.get(_floor_host, 0) + 1
                )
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
    except Exception:  # noqa: BLE001 - Record failure does not affect judgment (governance red line)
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
    if content_length is not None and content_length > MAX_RESPONSE_BYTES:
        logger.warning(
            f"⚠️ 响应 Content-Length={content_length} 超过上限 {MAX_RESPONSE_BYTES} 字节，已拒绝读取"
        )
        return b""
    body = resp.content
    if not isinstance(body, bytes):
        body = bytes(body or b"")
    if len(body) > MAX_RESPONSE_BYTES:
        logger.warning(f"⚠️ 响应体 {len(body)} 字节超过上限 {MAX_RESPONSE_BYTES}，已截断")
        return body[:MAX_RESPONSE_BYTES]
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
                    # 2026-10-04: Original hardcoded verify=False (consistent with aiohttp ssl=False).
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
        # Returning None is **completely indistinguishable** from 'request really failed' at the upper level
        # Retain downgrade behavior (httpx is optional enhancement), but must **mention once** (screen will flash with each hit).
        #
        # ⚠️ Must be `global`: Assignment within this function, Python treats it as a local variable ⇒ do not omit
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
        check_kill_switch(url)
        check_egress(url)
        check_ssrf(url)
        check_request_budget(url)
        verify_ssrf_resolution_pin(url)
        resp = await client.request(method, url, follow_redirects=redirect, **req_kwargs)
        raw_body = _read_response_body(resp)
        return resp.status_code, _decode_body(raw_body), dict(resp.headers)
    except KillSwitchError as exc:
        # Emergency stop to be logged separately (distinct from budget/outbound interception): operators must be able to identify in logs
        logger.warning(f"🛑 操作员急停生效，请求已中止（未发出）: {url} — {exc}")
        return None
    except (EgressBlockError, SSRFGuardError) as exc:
        logger.warning(f"出站安全防护拦截请求 {url}: {exc}")
        return None
    except ScopeGuardError as exc:
        # E5 out-of-bounds (`allowed_scope` non-empty and URL not in whitelist) **must be distinguishable** from 'request really failed'.
        logger.warning(f"E5 越界请求在 HTTP/2 路径被拦截（未发出请求）: {url} — {exc}")
        return None
    except (httpx.TimeoutException, httpx.HTTPError) as exc:
        logger.debug(f"HTTP/2 {method} 请求错误 {url}: {exc}")
        return None
    except Exception as exc:  # Bottom line: Return None for any exception, fallback to aiohttp by caller # noqa: BLE001 - T15: Error handling path, single point of exception must not interrupt main process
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
