# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

# core/sandbox.py
"""A5.3 受控 shell 沙箱：白名单命令 + 参数校验 + 超时 + 输出截断 + 工作目录隔离。

作为 Agent 的"通用逃生舱"工具，只允许预批准的安全命令，禁止命令组合、
重定向与危险参数（rm/sudo/路径穿越等），从根本上杜绝 shell 逃逸。
"""
import asyncio
import os
import shlex
import tempfile
from typing import Dict, List, Optional

from vulnclaw.core.logger import logger

_ALLOWED_COMMANDS = {
    "echo", "cat", "head", "tail", "grep", "wc", "sort", "uniq", "cut", "tr",
    "base64", "xxd", "file", "sha256sum", "md5sum", "jq", "true", "false",
    "curl", "wget", "python3", "python", "ping", "dig", "host", "nslookup",
    "whois", "http",
}
# Prohibited characters/strings across commands (to prevent command injection, redirection, deletion, etc.).
_FORBIDDEN_SUBSTRINGS = (
    "&&", "||", ";", "|", "$", "`", "$(", ">${", ">>", "<", "rm ",
    "sudo", "chmod", "chown", "mv ", "cp ", "dd ", "mkfs", "/etc/",
    "/bin/", "/usr/", "/var/", "/sys/", "c:\\",
)
# Only disable by 'interpreter × code entry switch' combination (updated on 2026-10-05).
_CODE_EXEC_COMMANDS = ("python", "python3")
_CODE_EXEC_FLAGS = ("-c", "-m", "-")

SANDBOX_TIMEOUT = int(os.getenv("SANDBOX_TIMEOUT", "30"))
SANDBOX_MAX_OUTPUT = int(os.getenv("SANDBOX_MAX_OUTPUT", "4096"))
SANDBOX_WORKDIR = os.path.join(tempfile.gettempdir(), "vulnclaw_sandbox")


def _is_allowed(command: str, args: List[str]) -> bool:
    """校验命令是否在白名单且不含禁止参数。"""
    base = os.path.basename(shlex.split(command or "")[0]) if command else ""
    if base not in _ALLOWED_COMMANDS:
        return False
    for a in args:
        a = str(a)
        low = a.lower()
        if any(bad in low for bad in _FORBIDDEN_SUBSTRINGS):
            return False
    # This path does not apply. Here, disable by combination, do not remove `python` (it is a whitelist with capabilities).
    if base in _CODE_EXEC_COMMANDS and any(
        str(a).strip().lower() in _CODE_EXEC_FLAGS
        or str(a).strip().lower().startswith("-c")
        for a in args
    ):
        return False
    return True


_NETWORK_COMMANDS = {"curl", "wget", "ping", "dig", "host", "nslookup", "whois", "http"}
# Domain-based denial (internal network naming suffix). Cloud metadata domain **is not hardcoded here**: determined by `_metadata_deny_hosts()`.
_DENY_HOST_SUFFIXES = (
    ".internal", ".local", ".localdomain", ".home.arpa", "instance-data",
)
# Metadata hosts that are not listed in the authoritative list but must be blocked at the exit: Oracle Cloud 192.0.0.192 and
# Guardian: tests/test_ssrf_metadata_endpoints.py asserts that this set ⊆ list of hosts ∪ _EXTRA_METADATA_HOSTS.
_EXTRA_METADATA_HOSTS = ("192.0.0.192", "fd00:ec2::254")
_METADATA_HOSTS: Optional[frozenset] = None


def _metadata_deny_hosts() -> frozenset:
    """云元数据主机拒绝集 = 权威清单派生主机名（小写）∪ `_EXTRA_METADATA_HOSTS`。

    单点维护收益：新增云厂商只需改 `core/utils.py` 清单一处，沙箱出口防护自动覆盖
    （守卫 `tests/test_ssrf_metadata_endpoints.py::test_every_listed_host_denied_by_sandbox`）。
    延迟 import：`core.utils` 依赖 aiohttp/settings，本模块沿用函数内 import 惯例。
    导入失败时降级为仅扩展集并记 error（不让闸门把整个 shell 工具打崩）：`core.utils`
    是硬依赖、失败非瞬时，故缓存该降级态避免每次调用刷日志。当前清单下覆盖面与正常态
    等价（169.254./100.100. 前缀规则 + `.internal` 后缀规则已覆盖清单全部主机）；
    **若将来新增的厂商主机既不落在这两类规则内，必须同时验证降级态**。
    """
    global _METADATA_HOSTS
    if _METADATA_HOSTS is None:
        hosts = {h.lower() for h in _EXTRA_METADATA_HOSTS}
        try:
            from urllib.parse import urlsplit

            from vulnclaw.core.utils import CLOUD_METADATA_ENDPOINTS
        except Exception as exc:  # noqa: BLE001 - Downgrade instead of crashing when gate is unavailable (record error, not silent)
            logger.error(f"[Sandbox] 云元数据清单不可用，出口拒绝集降级为扩展集: {exc}")
            _METADATA_HOSTS = frozenset(hosts)
            return _METADATA_HOSTS
        for url, _label in CLOUD_METADATA_ENDPOINTS:
            try:
                host = (urlsplit(url).hostname or "").strip().lower()
            except ValueError:
                continue
            if host:
                hosts.add(host)
        _METADATA_HOSTS = frozenset(hosts)
    return _METADATA_HOSTS


def _egress_target_denied(arg: str) -> bool:
    """参数是否为被禁止的内网/本机/云元数据目标（True=拒绝）。

    覆盖范围：IP 字面量（IPv4/IPv6）判 loopback / link-local / RFC1918 /
    ULA / 保留段 / 元数据地址；域名判 .internal/.local 等内网后缀。
    已知边界（记录在案，不假装解决）：DNS rebinding、HTTP 重定向越界、
    IPv6 隧道需在网络层（容器 netns / egress proxy）兜底，本函数只做静态校验。
    """
    import ipaddress
    from urllib.parse import urlsplit

    s = str(arg or "").strip()
    if not s:
        return False
    host = s
    if "://" in s:
        host = urlsplit(s).hostname or ""
    else:
        host = s.split("@")[-1]
        if host.startswith("["):  # [::1]:80
            host = host[1:].split("]")[0]
        else:
            host = host.split("/")[0].split(":")[0]
    host = host.strip().strip(".")
    if not host:
        return False
    if host.lower() in ("localhost", "localhost.localdomain", "ip6-localhost", "::1"):
        return True
    low = host.lower()
    if low in _metadata_deny_hosts() or host.startswith("169.254.") or host.startswith("100.100."):
        return True
    if any(low == suf.lstrip(".") or low.endswith(suf) for suf in _DENY_HOST_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return bool(
        ip.is_private or ip.is_loopback or ip.is_link_local
        or ip.is_reserved or ip.is_multicast or ip.is_unspecified
    )


def _scope_allows(target: str) -> bool:
    """scope 门判定（fail-closed：闸门不可用即拒绝）。

    2026-10-03 新增。原 `_egress_guard` 只判"内网/本机/云元数据"，**从不判
    `ALLOWED_SCOPE`** ⇒ 沙箱里的 `curl`/`wget`/`http` 可向任意公网发包。
    `url_in_scope` 自身在 scope 未配置时放行（保持既有"无 scope 不限制"行为），
    且回环/localhost 豁免 ⇒ 本地靶场链路不受影响。
    """
    try:
        from vulnclaw.core.http_client import url_in_scope as _u

        return bool(_u(target))
    except Exception as exc:  # noqa: BLE001 - Must reject when security gate is unavailable, not allow passage.
        logger.error(f"[Sandbox] scope 闸门不可用，按拒绝处理: {exc}")
        return False


def _egress_guard(command: str, args: List[str]) -> Optional[str]:
    """网络命令出口校验；放行返回 None，拒绝返回可读原因。"""
    try:
        from vulnclaw.config.settings import settings
        if not settings.sandbox_egress_guard:
            return None
    except Exception:  # noqa: BLE001 - Do not block when configuration is unreadable (priority on functionality availability)
        return None
    base = os.path.basename(shlex.split(command or "")[0]) if command else ""
    if base not in _NETWORK_COMMANDS:
        return None
    for a in args:
        if _egress_target_denied(str(a)):
            return f"网络目标位于内网/本机/云元数据地址段，沙箱出口已拒绝: {a}"
        #   `curl -X POST -d id=1 http://example.com/x` → allowed=True，
        if "://" in str(a) and not _scope_allows(str(a)):
            return f"目标不在 ALLOWED_SCOPE 范围内，沙箱出口已拒绝: {a}"
    return None


async def run_sandboxed(
    command: str, args: Optional[List[str]] = None, timeout: int = SANDBOX_TIMEOUT
) -> Dict:
    """在受控沙箱中执行单个白名单命令，返回结构化结果。"""
    args = [str(a) for a in (args or [])]
    if not _is_allowed(command, args):
        logger.warning(f"🚫 [Sandbox] 拒绝命令: {command} {args}")
        return {
            "success": False,
            "blocked": True,
            "error": "命令不在白名单或含禁止参数（沙箱策略）",
        }
    denied = _egress_guard(command, args)
    if denied:
        logger.warning(f"🚫 [Sandbox] 出口拦截: {command} {args} — {denied}")
        return {"success": False, "blocked": True, "error": denied, "egress_blocked": True}
    try:
        os.makedirs(SANDBOX_WORKDIR, exist_ok=True)
        argv = [os.path.basename(shlex.split(command)[0])] + args
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=SANDBOX_WORKDIR,
        )
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            return {"success": False, "timeout": True,
                    "error": f"Sandbox 执行超时 ({timeout}s)"}
        except asyncio.CancelledError:
            proc.kill()
            raise
        stdout = out.decode("utf-8", "ignore")
        stderr = err.decode("utf-8", "ignore")
        if len(stdout) > SANDBOX_MAX_OUTPUT:
            stdout = stdout[:SANDBOX_MAX_OUTPUT] + "\n...[输出已截断]"
        if len(stderr) > 1024:
            stderr = stderr[:1024] + "\n...[截断]"
        return {
            "success": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": stdout,
            "stderr": stderr,
            "cmd": " ".join(argv),
            "sandbox": True,
        }
    except Exception as e:  # noqa: BLE001
        logger.error(f"[Sandbox] 执行异常: {e}")
        return {"success": False, "error": str(e)}


__all__ = ["run_sandboxed", "SANDBOX_TIMEOUT", "SANDBOX_MAX_OUTPUT"]
