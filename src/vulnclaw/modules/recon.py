# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# ============================================================
# 合并自: modules/alive.py
# ============================================================

# modules/alive.py
"""
存活探测模块 - 修复版 v2.3
修复：
1. 修正变量作用域错误（subs 未定义）
2. 增强空列表处理，避免无效操作
3. 优化超时控制，增加重试逻辑
4. 统一使用 settings.TMP_DIR
5. 修复末尾 try 缺少 except 的语法错误
"""

import os
import json
import time
import subprocess
import shutil
import requests
import asyncio
from concurrent.futures import ThreadPoolExecutor, as_completed
from tqdm import tqdm
from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.settings import settings, TMP_DIR
from vulnclaw.core.tool_registry import run_tool, tool_available
# 合并文件顶部需先导入 typing：本文件 104/838/867 行的模块级函数签名在加载时求值，
# 而原 typing 导入位于第 956 行（port scanner 段），顺序错位 → Py3.11 上 import 即 NameError。
from typing import Any, Dict, List, Optional, Set

MAX_THREADS = settings.max_concurrent
COMPLIANT_THREADS = max(10, settings.max_concurrent // 4)
COMPLIANT_DELAY = settings.compliant_delay if settings.compliant else 0
TIMEOUT = settings.timeout
HTTPX_TIMEOUT = settings.recon_httpx_timeout

HEADERS = {
    "User-Agent": settings.user_agent,
    "X-Bug-Bounty": settings.bug_bounty_tag
}

FINGERPRINTS = {
    'PHP': ['X-Powered-By: PHP', 'PHPSESSID'],
    'ASP.NET': ['X-AspNet-Version', '__VIEWSTATE'],
    'nginx': ['Server: nginx'],
    'Apache': ['Server: Apache'],
    'WordPress': ['wp-content', 'wp-json'],
    'Java': ['JSESSIONID', 'Servlet'],
}

COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    80: "HTTP", 443: "HTTPS", 3306: "MySQL", 5432: "PostgreSQL",
    6379: "Redis", 27017: "MongoDB", 3389: "RDP", 5900: "VNC",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 3000: "Node.js",
    5000: "Python/Flask", 7000: "Custom", 8000: "HTTP-Alt",
    9000: "PHP-FPM", 9200: "Elasticsearch"
}


def clean_subdomain(sub: str) -> str:
    if '://' in sub:
        sub = sub.split('://')[-1]
    if ':' in sub:
        sub = sub.split(':')[0]
    if '/' in sub:
        sub = sub.split('/')[0]
    return sub


def _run_cmd_safe(cmd: list, timeout: int = 300) -> tuple:
    if not isinstance(cmd, list):
        raise ValueError(f"cmd 必须为列表，收到: {type(cmd)}")
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding='utf-8',
            errors='ignore'
        )
        return proc.stdout or "", proc.stderr or "", proc.returncode
    except subprocess.TimeoutExpired:
        return "", f"Timeout after {timeout}s", -1
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return "", str(e), -1


def _run_tool_sync(name: str, args: list, timeout: int = None) -> tuple:
    # P3-12：run_sync 安全包装（事件循环内调用不再炸）
    from vulnclaw.core.utils import run_sync as _run_sync_name
    result = _run_sync_name(run_tool(name, args=args, timeout=timeout))
    return (
        result.get("stdout", ""),
        result.get("stderr", result.get("error", "")),
        result.get("returncode", -1),
    )


async def run_ehole_finger_async(targets: List[str], timeout: int = 120) -> Dict[str, list]:
    """EHole 指纹识别（可选外部工具）→ {url: [指纹名]}。

    接线纪律见 docs/records/incidents/2026-09-11-declared-not-wired.md —— 声明 ≠ 接线：可用性判定必须走 core.tool_registry.tool_available（禁止 shutil.which）、旗标须与工具 `-h` 实测一致、结果解析须对得上真实输出。
    任何异常一律静默降级——指纹只是增强，绝不能拖垮 recon。
    """
    out: Dict[str, list] = {}
    if not targets:
        return out
    try:
        from vulnclaw.core.tool_registry import run_tool, tool_available
        if not tool_available("EHole"):
            return out
    except Exception:  # noqa: BLE001
        return out

    list_fd, list_path = tempfile.mkstemp(suffix=".txt", prefix="ehole_targets_")
    os.write(list_fd, "\n".join(targets).encode("utf-8", "ignore"))
    os.close(list_fd)
    out_fd, out_path = tempfile.mkstemp(suffix=".json", prefix="ehole_out_")
    os.close(out_fd)
    try:
        await run_tool("EHole", args=["finger", "-l", list_path, "-o", out_path,
                                      "-t", "20"], timeout=timeout)
        if not (os.path.exists(out_path) and os.path.getsize(out_path) > 0):
            return out  # 无命中：EHole 不写文件
        with open(out_path, "r", encoding="utf-8", errors="ignore") as fh:
            rows = json.load(fh)
        if not isinstance(rows, list):
            return out
        for r in rows:
            if not isinstance(r, dict):
                continue
            url = str(r.get("url") or r.get("URL") or "").strip()
            if not url:
                continue
            names = []
            for k in ("cms", "name", "fid", "fingerprint"):
                v = r.get(k)
                if isinstance(v, str) and v.strip() and v.strip() not in names:
                    names.append(v.strip())
            if names:
                out[url.rstrip("/")] = names
        return out
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"EHole 指纹识别跳过: {exc}")
        return out
    finally:
        for p in (list_path, out_path):
            try:
                if os.path.exists(p):
                    os.remove(p)
            except OSError:
                pass


async def enrich_alive_fingerprints(alive: list, timeout: int = 120) -> list:
    """用 EHole 补齐存活资产的"技术指纹"（增强项，失败不影响原数据）。

    内置 FINGERPRINTS 只认几十种常见中间件；EHole 有上千条重点系统指纹
    （OA / VPN / Weblogic / phpMyAdmin…），能显著提升"资产里有什么"的可见性。
    """
    if not alive:
        return alive
    try:
        targets = [str(a.get("url") or "").rstrip("/") for a in alive
                   if isinstance(a, dict) and a.get("url")]
        fp = await run_ehole_finger_async(targets, timeout=timeout)
        if not fp:
            return alive
        for a in alive:
            if not isinstance(a, dict):
                continue
            key = str(a.get("url") or "").rstrip("/")
            names = fp.get(key) or []
            if not names:
                continue
            techs = list(a.get("technologies") or [])
            for n in names:
                if n not in techs:
                    techs.append(n)
            a["technologies"] = techs
        logger.info(f"      🧬 EHole 指纹增强：{len(fp)} 个资产命中")
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"EHole 指纹增强跳过: {exc}")
    return alive


def alive_scan(subdomains: list, compliant: bool = False) -> list:
    if not subdomains:
        logger.warning("子域名列表为空，跳过存活探测")
        return []

    cleaned_subs = []
    for sub in subdomains:
        cleaned = clean_subdomain(sub)
        if cleaned and cleaned not in cleaned_subs:
            cleaned_subs.append(cleaned)

    if not cleaned_subs:
        logger.warning("清洗后无有效子域名，跳过存活探测")
        return []

    total_count = len(cleaned_subs)
    logger.info(f"开始存活探测（共 {total_count} 个子域名）")

    max_workers = COMPLIANT_THREADS if compliant else MAX_THREADS
    delay = COMPLIANT_DELAY if compliant else 0
    alive = []  # 确保 alive 始终定义

    # 1. httpx
    # 2026-10-07（T1-1）：`shutil.which("httpx")` → `tool_available("httpx")`。
    #缺陷：门禁与执行用**两套口径** —— `shutil.which` 只看系统 PATH，
    # 而受治理的第三方工具在 `thirdparty/` 下（如 arjun / rad / ffuf）
    # ⇒ 门禁 False、registry True ⇒ **httpx 分支被静默跳过**，
    #   控制流落到内置慢速探测，**无任何日志**说明首选工具被跳过。
    # 本机两者恰好一致（httpx 在 PATH）⇒ **缺陷潜伏**。
    # 同形态既成事故见 tests/test_tool_wiring_regressions.py:7-8（arjun 永久空转）。
    # 本文件 `_check_tool`（:1328-1330）已有明文注释警告过这个坑，此处是漏改。
    if tool_available("httpx"):
        logger.info("  [~] 使用 httpx 探测...")
        temp_subs = os.path.join(TMP_DIR, "_temp_subs.txt")
        try:
            with open(temp_subs, "w", encoding="utf-8") as f:
                for s in cleaned_subs:
                    f.write(s + "\n")

            stdout, stderr, code = _run_tool_sync(
                "httpx",
                ["-l", temp_subs],
                timeout=None,
            )

            if code == 0 and stdout:
                for line in stdout.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        data = json.loads(line)
                        url = data.get("url", "")
                        status = data.get("status_code", 0)

                        if 200 <= status < 400 and status != 308:
                            tech = data.get("tech")
                            if tech is None:
                                tech = []
                            elif not isinstance(tech, list):
                                tech = [str(tech)] if tech else []

                            server = data.get("webserver", "") or data.get("server", "")
                            content_type = data.get("content_type", "") or ""

                            alive.append({
                                "url": url,
                                "status": status,
                                "title": data.get("title", "N/A") or "N/A",
                                "technologies": tech,
                                "server": server,
                                "content_type": content_type,
                                "content_length": data.get("content_length", 0) or 0
                            })
                    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                        continue

                if alive:
                    logger.info(f"  [+] httpx 发现 {len(alive)}/{total_count} 个存活")
                    return alive
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"  ⚠️ httpx 探测异常: {e}")
        finally:
            if os.path.exists(temp_subs):
                try:
                    os.remove(temp_subs)
                except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    audit_suppressed()

    # 2. httprobe —— **已移除（2026-09-17）**
    # 移除理由（三条，都有据可查）：
    #   ① **能力完全被 httpx 覆盖**：httpx 同时给出存活 + 状态码 + 标题 + 技术栈 +
    #      content-type + content-length（见上面第 1 分支）；httprobe 只能吐
    #      "哪些 host 有 HTTP 响应"，且这里还得把 status 硬编码成 200、title 写 "N/A";
    #   ② **它本就不是能力链的一环**：`tool_directory.yaml` 的 liveness candidates
    #      只有 `[httpx]`（builtin_fallback=builtin_probe），httprobe 从未被列入
    #      —— 它是遗留的硬编码第二分支，绕过统一的能力解析；
    #   ③ 移除后探测路径收敛为 **httpx → 内置探测**，降级链语义一致且更短。
    # 注：`tool_registry.run_tool` 的 docstring 里曾以 httprobe 举例 stdin 用法，
    # 已同步改为通用表述，避免留下指向已移除工具的示例。

    # 3. 内置探测（慢速）
    logger.info("  [~] 使用内置探测（慢速）...")
    subs_to_probe = cleaned_subs
    logger.info(f"      内置探测将处理全部 {len(subs_to_probe)} 个子域名")

    if len(subs_to_probe) > 500:
        logger.info(f"      ⚠️ 子域名数量较多（{len(subs_to_probe)} 个），内置探测可能较慢")

    def check_one(sub):
        for scheme in ['https', 'http']:
            url = f"{scheme}://{sub}"
            if delay > 0:
                time.sleep(delay)
            try:
                r = requests.get(
                    url,
                    headers=HEADERS,
                    timeout=TIMEOUT,
                    # 2026-10-04：原硬编码 verify=False。默认仍为 False（自签靶机是
                    # 本项目主场景），但 VULNCLAW_TLS_VERIFY=1 可开启严格校验。
                    verify=bool(settings.tls_verify),
                    allow_redirects=False
                )
                title = 'N/A'
                if '<title>' in r.text:
                    start = r.text.find('<title>') + 7
                    end = r.text.find('</title>', start)
                    title = r.text[start:end].strip() if end != -1 else 'N/A'

                combined = '\n'.join([f"{k}: {v}" for k, v in r.headers.items()]) + r.text[:2000]
                techs = []
                for tech, patterns in FINGERPRINTS.items():
                    for p in patterns:
                        if p in combined:
                            techs.append(tech)
                            break

                return {
                    "url": url,
                    "status": r.status_code,
                    "title": title,
                    "technologies": techs,
                    "server": r.headers.get('Server', ''),
                    "content_type": r.headers.get('Content-Type', ''),
                    "content_length": len(r.text)
                }
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                audit_suppressed()
        return None

    with tqdm(total=len(subs_to_probe), desc="探测存活") as pbar:
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(check_one, sub): sub for sub in subs_to_probe}
            for future in as_completed(futures):
                try:
                    res = future.result()
                    if res:
                        alive.append(res)
                except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    logger.debug(f"内置探测异常: {e}")
                pbar.update(1)

    logger.info(f"[+] 存活 Web 资产: {len(alive)} 个")
    return alive


__all__ = ['alive_scan', 'port_scan']

# ============================================================
# 合并自: modules/subdomain.py
# ============================================================

# modules/subdomain.py
"""
子域名收集模块 - 修复版 v2.2
修复：
1. 增加超时时间（60s → 120s），减少超时概率
2. 改进错误处理，避免因超时导致变量未定义
3. 增加空列表保护
4. 优化工具调用异常捕获
"""

import dns.resolver  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import concurrent.futures  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import random  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import aiohttp  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import uuid  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
from vulnclaw.core.utils import get_tool_path  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
from vulnclaw.core.settings import settings  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MAX_THREADS = settings.max_concurrent
COMPLIANT_THREADS = max(10, settings.max_concurrent // 4)
COMPLIANT_DELAY = settings.compliant_delay if settings.compliant else 0
DNS_TIMEOUT = settings.recon_dns_timeout
SUB_TIMEOUT = settings.recon_subdomain_timeout  # 原 60→120，外置
# 2026-09-17：ASSET_TIMEOUT 已移除（assetfinder 下线后无使用者）
DNS_SLEEP_MIN = settings.recon_dns_sleep_min
DNS_SLEEP_MAX = settings.recon_dns_sleep_max
BRUTE_LIMIT = settings.recon_brute_limit

SUBfinder_PATH = get_tool_path("subfinder") or os.path.join(BASE_DIR, "thirdparty", "subfinder")
# 2026-09-17：ASSETFINDER_PATH 已移除 —— assetfinder 下线
# （subfinder 是同一生态的主动维护版，被动源覆盖度为 assetfinder 的 3-5 倍）

API_SUBDOMAINS = [
    "api", "graphql", "auth", "oauth", "login", "signin", "signup",
    "cdn", "static", "assets", "media", "files", "uploads",
    "dev", "test", "staging", "qa", "uat", "preprod", "sandbox",
    "console", "dashboard", "portal", "gateway", "proxy",
    "v1", "v2", "v3", "v4", "v5", "v6",
    "admin", "manage", "control", "system", "ops",
    "monitor", "metrics", "logs", "trace", "debug",
    "docs", "swagger", "redoc", "openapi", "graphiql",
]


def _is_internal_domain(domain: str) -> bool:
    """快速判断"该目标没必要调公网 OTX/crt/urlscan"。
    判断为 True 时，公网 API 阶段直接短路返回空，避免 5×指数退避浪费 2~5 分钟。
    命中条件（任一）：
      - 纯 IP 且是 127.0.0.0/8 / 10.0.0.0/8 / 172.16.0.0/12 / 192.168.0.0/16 / ::1 / fc00::/7
      - 主机名不含 '.' （纯内网 hostname）
      - 结尾是 .local / .localhost / .internal / .corp / .lan / .intranet（常见内网 TLD）
    """
    if not domain:
        return True
    d = domain.strip().lower()
    if '.' not in d:
        return True
    for pseudo_tld in ('.local', '.localhost', '.internal', '.corp', '.lan', '.intranet'):
        if d.endswith(pseudo_tld):
            return True
    # IP 判定（v4 / v6）
    try:
        import ipaddress as _ip
        ip = _ip.ip_address(d.rstrip('.'))
        return ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast or ip.is_unspecified
    except (ValueError, TypeError):
        audit_suppressed()
    return False


def get_otx_with_retry(domain: str, max_retries: int = 5) -> dict:
    """查询 AlienVault OTX API，带指数退避重试。内网目标短路返回 None。"""
    if settings.osint_disable:
        logger.info("  OTX 跳过（OSINT_DISABLE=1）")
        return None
    if _is_internal_domain(domain):
        logger.info(f"  OTX 跳过（内网目标: {domain}）")
        return None
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
    for attempt in range(max_retries):
        try:
            resp = requests.get(url, timeout=15)
            if resp.status_code == 200:
                return resp.json()
            elif resp.status_code == 429:
                wait = min(5 ** attempt, 60)
                logger.warning(f"  OTX API 限流 (429)，等待 {wait}s (尝试 {attempt + 1}/{max_retries})")
                time.sleep(wait)
                continue
            else:
                return None
        except requests.exceptions.Timeout:
            if attempt < max_retries - 1:
                time.sleep(settings.recon_retry_backoff_base_s ** attempt)
                continue
            return None
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"  OTX API 异常: {e}")
            return None
    return None


async def _fetch_ct_subdomains(domain: str) -> list:
    """从 crt.sh 获取历史证书中的子域名。内网目标短路空。"""
    if settings.osint_disable:
        logger.info("  crt.sh 跳过（OSINT_DISABLE=1）")
        return []
    if _is_internal_domain(domain):
        logger.info(f"  crt.sh 跳过（内网目标: {domain}）")
        return []
    subdomains = set()
    try:
        async with aiohttp.ClientSession() as session:
            url = f"https://crt.sh/?q=%25.{domain}&output=json"
            async with session.get(url, timeout=10) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    for entry in data:
                        name = entry.get('name_value')
                        if name and not name.startswith('*'):
                            for sub in name.split('\n'):
                                sub = sub.strip()
                                if sub.endswith(f".{domain}") and sub != domain:
                                    subdomains.add(sub)
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.warning(f"CT 子域名查询失败: {e}")
    return list(subdomains)


async def run_subfinder_async(domain: str, timeout: int = SUB_TIMEOUT) -> list:
    """异步执行 subfinder，使用列表传参，临时文件用 uuid"""
    if not SUBfinder_PATH or not os.path.exists(SUBfinder_PATH):
        logger.debug("subfinder 未找到或不可用")
        return []

    output_file = os.path.join(TMP_DIR, f"subfinder_{uuid.uuid4().hex[:8]}.txt")
    try:
        result = await run_tool(
            "subfinder",
            args=[
                "-d", domain,
                "-timeout", str(timeout),
                "-o", output_file,
            ],
            timeout=timeout + 10,
        )
        code = result.get("returncode", -1)
        result.get("stdout", "")
        result.get("stderr", result.get("error", ""))
        subs = []
        if os.path.exists(output_file):
            with open(output_file, 'r', encoding='utf-8') as f:
                subs = [line.strip() for line in f if line.strip()]
            os.remove(output_file)
        if code != 0 and code != -1:
            logger.warning(f"Subfinder 执行失败，返回码 {code}")
        return subs
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.warning(f"Subfinder 执行异常: {e}")
        return []


# 2026-09-17：`run_assetfinder_async` 已移除（assetfinder 下线）。
# 原实现只是把 `-subs-only <domain>` 交给 assetfinder 并逐行取结果，
# 能力完全被 subfinder 覆盖（后者聚合数十个被动源，是同一生态的主动维护版）。


def _resolve_wordlist_path(wordlist: str) -> str:
    """Resolve reorganized and legacy dictionary locations in priority order."""
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    filename = os.path.basename(wordlist)
    if filename == "subdomains_top5000.txt" and not os.path.isabs(wordlist):
        candidates = [
            os.path.join(project_root, "core", "data", filename),
            os.path.join(project_root, "thirdparty", filename),
            wordlist,
        ]
    else:
        candidates = [wordlist]
        if not os.path.isabs(wordlist):
            candidates.extend([
                os.path.join(project_root, wordlist),
                os.path.join(project_root, "core", "data", wordlist),
                os.path.join(project_root, "thirdparty", wordlist),
            ])

    for candidate in dict.fromkeys(candidates):
        if os.path.isfile(candidate):
            return candidate
    return wordlist


def brute_force_subdomains(domain: str, wordlist: str = "subdomains_top5000.txt", limit: int = BRUTE_LIMIT) -> list:
    """
    DNS 暴力枚举（同步版本，使用线程池）
    修复：增加超时控制
    """
    found = []
    wordlist = _resolve_wordlist_path(wordlist)

    if not os.path.exists(wordlist):
        common_subs = list(settings.common_dirs) if settings.common_dirs else []
        common_subs.extend(API_SUBDOMAINS)
        common_subs = list(dict.fromkeys(common_subs))
        priority_keywords = ['api', 'graphql', 'auth', 'oauth', 'login', 'cdn', 'static']
        common_subs.sort(key=lambda x: (0 if x in priority_keywords else 1, x))
        subs = common_subs[:limit]
        logger.info(f"✅ 使用增强字典（{len(subs)} 个条目，含 API 子域）")
    else:
        with open(wordlist, 'r', encoding='utf-8') as f:
            all_subs = [line.strip() for line in f if line.strip()]
        subs = list(dict.fromkeys(all_subs))[:limit]
        logger.info(f"✅ 使用字典文件 {wordlist}（{len(subs)} 个条目）")

    logger.info(f"加载 {len(subs)} 个高频子域名，开始慢速爆破...")
    resolver = dns.resolver.Resolver()
    resolver.timeout = DNS_TIMEOUT
    resolver.lifetime = DNS_TIMEOUT

    def check(sub):
        full = f"{sub}.{domain}"
        time.sleep(random.uniform(DNS_SLEEP_MIN, DNS_SLEEP_MAX))
        try:
            answers = resolver.resolve(full, 'A')
            if answers:
                return full
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.Timeout):
            audit_suppressed()
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            audit_suppressed()
        return None

    max_workers = min(MAX_THREADS // 2, 10)
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(check, sub) for sub in subs]
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res:
                found.append(res)

    logger.info(f"DNS 爆破完成，命中 {len(found)} 个")
    return found


async def get_subdomains_async(domain: str, compliant: bool = True, skip_subfinder: bool = False) -> list:
    """异步主流程：工具扫描 + DNS爆破 + CT + 公开API"""
    # 2026-09-23：能力总开关。scope 已固定的场景（赏金项目）枚举出的子域多数不在
    # 授权范围，既烧任务又有越界风险；关掉即整段跳过。默认 True 保持原行为。
    if not settings.enable_subdomain_enum:
        logger.info("  [~] 子域枚举已关闭（ENABLE_SUBDOMAIN_ENUM=0），跳过")
        return []
    # 合规告知：公网 OSINT 子域枚举会把目标域名发往第三方服务，可 OSINT_DISABLE=1 关闭
    if not settings.osint_disable:
        logger.warning("🌐 [OSINT 合规告知] 子域枚举会把目标域名发往公网第三方服务 (crt.sh / AlienVault OTX / urlscan.io)；如不接受请设 OSINT_DISABLE=1 关闭。")
    logger.info(f"🔍 开始收集子域名: {domain}")
    final_subs = set()

    # 0. 取当前 loop，之后统一用 loop.run_in_executor 替代 asyncio.to_thread
    try:
        _loop = asyncio.get_running_loop()
    except RuntimeError:
        _loop = None

    def _offload(fn, *args, **kwargs):
        """兼容版：有 loop → run_in_executor；没 loop → 同步跑（容错）"""
        if _loop is not None:
            return _loop.run_in_executor(None, lambda: fn(*args, **kwargs))
        # 降级：同步执行（仅在意外情况下）
        future = asyncio.Future()
        try:
            future.set_result(fn(*args, **kwargs))
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            future.set_exception(e)
        return future

    # 1. 工具扫描（内网目标跳过：subfinder 无法发现回环/私网伪域）
    # 无损加速：subfinder 不再单独成阶段，与 DNS 爆破/CT/API 一起并发。
    # 2026-09-17：assetfinder 下线（原与 subfinder 并列），表述随之收敛。
    async def _collect_subfinder() -> list:
        if skip_subfinder or _is_internal_domain(domain):
            return []
        try:
            result = await asyncio.wait_for(run_subfinder_async(domain, SUB_TIMEOUT), timeout=settings.recon_subfinder_wait_s)
            return result if isinstance(result, list) else []
        except asyncio.TimeoutError:
            logger.warning("  Subfinder 超时 (100s)，跳过该数据源")
            return []
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"  Subfinder 协程异常: {e}")
            return []

    # 2026-09-17：`_collect_assetfinder` 已移除（assetfinder 下线）—— 并发源由 6 个减为 5 个

    # 无损加速：DNS 爆破 / crt.sh / OTX+Urlscan 独立数据源并发执行，
    # 墙钟时间从 sum(t) 降为 max(t)；各源独立硬超时，单源超时不拖垮整体。
    async def _collect_brute() -> list:
        if _is_internal_domain(domain):
            logger.info(f"  DNS 暴力枚举跳过（内网目标: {domain}）")
            return []
        try:
            brute = await asyncio.wait_for(
                _offload(brute_force_subdomains, domain, "subdomains_top5000.txt", BRUTE_LIMIT),
                timeout=settings.recon_dns_brute_wait_s,
            )
            return list(brute or [])
        except asyncio.TimeoutError:
            logger.warning("  DNS 爆破总超时 (100s)，跳过该数据源")
            return []
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"  DNS 爆破失败: {e}")
            return []

    async def _collect_ct() -> list:
        try:
            # crt.sh 高峰期可能挂起，45s 硬超时（该源为补充源，超时无伤）
            return await asyncio.wait_for(_fetch_ct_subdomains(domain), timeout=settings.recon_crtsh_wait_s)
        except asyncio.TimeoutError:
            logger.warning("  CT 查询超时 (45s)，跳过该数据源")
            return []
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"CT 查询失败: {e}")
            return []

    async def _collect_apis() -> set:
        api_subs: set = set()
        if _is_internal_domain(domain):
            logger.info(f"  目标 {domain} 判定为内网/回环/私网，跳过 OTX + Urlscan 公网 API 查询")
            return api_subs
        try:
            # 修复：OTX 429 指数退避最坏可累计 ~235s，整体包 60s 硬超时，超时即放弃该数据源
            otx_data = await asyncio.wait_for(
                _offload(get_otx_with_retry, domain, 2), timeout=settings.recon_otx_wait_s
            )
            if otx_data:
                for record in otx_data.get('passive_dns', []):
                    if 'hostname' in record:
                        api_subs.add(record['hostname'])
                logger.info(f"  OTX 新增 {len(otx_data.get('passive_dns', []))} 条记录")
        except asyncio.TimeoutError:
            logger.warning("  OTX API 总超时 (60s)，跳过该数据源")
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"  OTX API 失败: {e}")
        return api_subs

    def _query_urlscan(domain_target: str):
        if settings.osint_disable:
            logger.info("  Urlscan 跳过（OSINT_DISABLE=1）")
            return None, set()
        if _is_internal_domain(domain_target):
            return None, set()
        try:
            resp = requests.get(
                f"https://urlscan.io/api/v1/search/?q=domain:{domain_target}",
                timeout=settings.recon_urlscan_http_timeout
            )
            if resp.status_code == 200:
                payload = resp.json()
                found = set()
                for res in payload.get('results', []):
                    if 'page' in res and 'domain' in res['page']:
                        found.add(res['page']['domain'])
                return None, found
            return resp.status_code, set()
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return str(e), set()

    async def _collect_urlscan() -> set:
        if _is_internal_domain(domain):
            return set()
        try:
            urlscan_status, us_subs = await asyncio.wait_for(
                _offload(_query_urlscan, domain), timeout=settings.recon_urlscan_wait_s
            )
            if isinstance(urlscan_status, int) and urlscan_status != 200:
                logger.warning(f"  Urlscan API 返回 {urlscan_status}")
            elif isinstance(urlscan_status, str):
                logger.warning(f"  Urlscan API 失败: {urlscan_status}")
            else:
                return set(us_subs)
        except asyncio.TimeoutError:
            logger.warning("  Urlscan API 超时 (20s)，跳过该数据源")
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"  Urlscan API offload 失败: {e}")
        return set()

    # 2. 全部 5 个数据源（Subfinder/DNS爆破/crt.sh/OTX/Urlscan）单阶段并发，
    # 墙钟 = max(各源) ≈ 100s，且远低于上层 120s 硬超时——修复了旧版两阶段串行
    # （subfinder 120s + 其余 100s）导致的超时丢数据问题。
    # 2026-09-17：Assetfinder 下线，并发源由 6 降为 5（gather 解包同步调整，勿错位）。
    logger.info("  [并发] Subfinder + DNS爆破 + crt.sh + OTX + Urlscan 全源并发...")
    sub_result, brute_result, ct_subs, api_subs, us_subs = await asyncio.gather(
        _collect_subfinder(),
        _collect_brute(),
        _collect_ct(),
        _collect_apis(),
        _collect_urlscan(),
    )
    final_subs.update(sub_result)
    logger.info(f"  工具扫描发现: {len(sub_result)} 个")
    final_subs.update(brute_result)
    final_subs.update(ct_subs)
    final_subs.update(api_subs)
    final_subs.update(us_subs)
    logger.info(f"  DNS 爆破新增: {len(brute_result)} 个")
    logger.info(f"  CT 日志新增: {len(ct_subs)} 个")
    logger.info(f"  公开 API 新增: {len(api_subs) + len(us_subs)} 个")

    final_list = list(final_subs)
    logger.info(f"✅ 共收集到 {len(final_list)} 个去重子域名")
    return final_list


async def get_subdomains_batch_async(domains: List[str], compliant: bool = True,
                                     max_api_concurrent: int = 5) -> Dict[str, list]:
    """批量子域名收集（P0-4）：
    - subfinder 用 -dL 单进程批量扫描全部目标（减少进程启动与连接开销）
    - 其余数据源（DNS爆破/crt.sh/OTX/urlscan）按目标限并发
    - 返回 {domain: [subdomains]}（已去重合并）
    """
    if not domains:
        return {}
    # 2026-09-23：能力总开关（与 get_subdomains_async 同源判定，覆盖批量入口）
    if not settings.enable_subdomain_enum:
        logger.info("  [~] 子域枚举已关闭（ENABLE_SUBDOMAIN_ENUM=0），跳过批量收集")
        return {d: [] for d in domains}
    logger.info(f"🔍 [BATCH-SUB] 批量子域名收集: {len(domains)} 个目标")
    subfinder_subs = await _run_subfinder_batch_async(domains)
    sem = asyncio.Semaphore(max_api_concurrent)

    async def _one(domain: str):
        async with sem:
            subs = await get_subdomains_async(domain, compliant, skip_subfinder=True)
            return domain, subs

    results: Dict[str, list] = {d: [] for d in domains}
    gathered = await asyncio.gather(*[_one(d) for d in domains], return_exceptions=True)
    for r in gathered:
        if isinstance(r, tuple):
            d, subs = r
            merged = list(set(list(subfinder_subs.get(d, [])) + list(subs or [])))
            results[d] = merged
            logger.info(f"✅ [BATCH-SUB] {d}: {len(merged)} 个子域名")
    return results


async def _run_subfinder_batch_async(domains: List[str]) -> Dict[str, list]:
    """subfinder -dL 批量模式：单进程扫描全部目标，按根域后缀归类返回。"""
    result: Dict[str, list] = {d: [] for d in domains}
    public = [d for d in domains if not _is_internal_domain(d)]
    if not public or not SUBfinder_PATH or not os.path.exists(SUBfinder_PATH):
        return result
    tmp_file = ""
    output_file = os.path.join(TMP_DIR, f"subfinder_batch_{uuid.uuid4().hex[:8]}.txt")
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as f:
            f.write("\n".join(public))
            tmp_file = f.name
        await asyncio.wait_for(
            run_tool(
                "subfinder",
                args=["-dL", tmp_file, "-timeout", str(SUB_TIMEOUT), "-o", output_file],
                timeout=SUB_TIMEOUT + 15,
            ),
            timeout=SUB_TIMEOUT + 15,
        )
        raw: List[str] = []
        if os.path.exists(output_file):
            with open(output_file, 'r', encoding='utf-8') as f:
                raw = [line.strip() for line in f if line.strip()]
            try:
                os.remove(output_file)
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                audit_suppressed()
        for sub in raw:
            for d in public:
                if sub == d or sub.endswith("." + d):
                    result.setdefault(d, []).append(sub)
                    break
        logger.info(f"  [BATCH-SUB] subfinder -dL 发现 {len(raw)} 个子域名")
    except asyncio.TimeoutError:
        logger.warning("  [BATCH-SUB] subfinder 批量超时，回退逐域收集")
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.warning(f"  [BATCH-SUB] subfinder 批量失败: {e}")
    finally:
        if tmp_file:
            try:
                os.unlink(tmp_file)
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                audit_suppressed()
    return result


def get_subdomains(domain: str, compliant: bool = True) -> list:
    """同步入口：不依赖调用方 loop，自己独立 loop 跑。"""
    def _run():
        try:
            import uvloop  # type: ignore
            asyncio.set_event_loop_policy(uvloop.EventLoopPolicy())
        except ImportError:
            audit_suppressed()
        # P3-12：run_sync 安全包装（事件循环内调用不再炸）
        from vulnclaw.core.utils import run_sync as _run_sync_sub
        return _run_sync_sub(get_subdomains_async(domain, compliant))

    # 如果当前线程已在运行 loop（比如被 to_thread/run_in_executor 丢进来的 worker 线程）：
    # 直接 asyncio.run 会更简单、更稳定（每个 run() 创建全新独立 loop）
    try:
        asyncio.get_running_loop()
        # 有运行中的 loop — 另起一个全新线程执行 asyncio.run，彻底隔离
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            return executor.submit(_run).result(timeout=max(SUB_TIMEOUT * 2 + 60, 300))
    except RuntimeError:
        return _run()


__all__ = ['get_subdomains', 'get_subdomains_async']

# ============================================================
# 合并自: modules/port_scan.py
# ============================================================

# modules/port_scan.py
"""
端口扫描模块 - 修复版 v2.2
修复：
1. 🔥 移除 run_command（shell=True），改用 run_cmd_async（列表传参）
2. 增强 nmap 输出解析，处理 filtered/closed 状态
3. 内置扫描改用异步 socket（asyncio.open_connection）
4. 增加超时控制
"""
import tempfile  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import os  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
import re  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import
from typing import Dict, List  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import

from vulnclaw.core.settings import settings  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import


class PortScanner:
    def __init__(self):
        self.tool = settings.port_scan_tool
        self.ports = settings.port_scan_ports
        self.rate = settings.port_scan_rate
        # fscan 的服务识别产物（`service`/`product`/`os`/`server`/`title`/`banner`）。
        # 端口扫描的对外契约仍是 `Set[int]`；这份富信息由 `scan_services()` 单独提供，
        # 避免为了带上服务名而改动 `scan()` 的既有返回类型（会波及 dag/executor.py 等调用方）。
        self.fscan_services: List[Dict[str, Any]] = []

    async def _scan_with_rustscan(self, hosts: List[str]) -> Set[int]:
        """rustscan: 快速端口扫描（Rust 实现，通常显著快于 nmap）。

        ⚠️ 2026-09-17 接线：此前 rustscan 只在治理目录声明、**全项目零调用**
        （典型的"声明 ≠ 接线"）。实测命令与输出
        （`rustscan -a 127.0.0.1 -p 135 -g`）：
          stdout 形如 `127.0.0.1 -> [135]` —— **只列 open 端口**（closed 不出现），
          加 `-g` 走 grepable 输出以避开默认输出里的 ANSI 颜色码。
        """
        if not tool_available("rustscan"):
            return set()
        try:
            result = await run_tool(
                "rustscan",
                args=[
                    "-a", ",".join(str(h) for h in hosts[:64]),
                    "-p", str(self.ports),
                    "-b", str(self.rate),
                    "-g",
                ],
                timeout=180,
            )
        except Exception as e:  # noqa: BLE001
            logger.warning(f"rustscan 扫描异常: {e}")
            return set()

        ports: Set[int] = set()
        for line in (result.get("stdout") or "").splitlines():
            m = re.search(r"->\s*\[([^\]]*)\]", line)
            if not m:
                continue
            for p in m.group(1).split(","):
                p = p.strip()
                if p.isdigit():
                    ports.add(int(p))
        if ports:
            logger.info(f"  [+] rustscan 发现 {len(ports)} 个开放端口")
        return ports

    async def _scan_with_nmap(self, hosts: List[str]) -> Set[int]:
        """使用 nmap 扫描（异步安全）"""
        # ⚠️ 2026-09-17：原为 shutil.which("nmap") —— 会把"装在 thirdparty/ 但不在
        #   系统 PATH"的 nmap 误判为不可用。tool_directory.yaml 顶部纪律明令禁止用
        #   which 做工具门禁（arjun 曾因此永久空转）。改用 tool_available，与
        #   run_tool 的解析口径完全一致。
        if not tool_available("nmap"):
            return set()

        # 使用临时文件存储主机列表
        with tempfile.NamedTemporaryFile(mode='w+', delete=False, suffix='.txt') as f:
            for h in hosts:
                f.write(h + "\n")
            tmpfile = f.name

        try:
            result = await run_tool(
                "nmap",
                args=[
                    "-p", self.ports, "-sS", "-T5",
                    "--min-rate", str(self.rate), "-iL", tmpfile,
                    "-oG", "-", "--host-timeout", "30",
                ],
            )
            code = result.get("returncode", -1)
            stdout = result.get("stdout", "")
            result.get("stderr", result.get("error", ""))
            ports = set()
            if code == 0:
                for line in stdout.splitlines():
                    if "Ports:" in line:
                        ports_part = line.split("Ports:")[1].strip()
                        if not ports_part:
                            continue
                        for p in ports_part.split(","):
                            p = p.strip()
                            if not p:
                                continue
                            if "/" in p:
                                # 见 docs/records/incidents/2026-09-17-tool-flag-semantics-mismatch.md —— grepable 端口项格式是 <port>/<state>/<proto>/...，原代码只取 split("/")[0] **不看 state** ⇒ `80/closed/tcp//http///` 这类 closed 端口也进"开放端口"集合（后续还会对并不存在的端口做服务探测）。故只收 state == open。
                                parts = p.split("/")
                                port_str = parts[0].strip()
                                state = parts[1].strip().lower() if len(parts) > 1 else ""
                                if port_str.isdigit() and state == "open":
                                    ports.add(int(port_str))
                            elif p.isdigit():
                                # 极简格式（仅端口号）无法判断状态，保守起见不采信
                                continue
            return ports
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"nmap 扫描异常: {e}")
            return set()
        finally:
            if os.path.exists(tmpfile):
                try:
                    os.unlink(tmpfile)
                except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    audit_suppressed()

    @staticmethod
    def _fscan_records(stdout: str, out_file: str) -> List[Dict[str, Any]]:
        """归一 fscan 的两种输出为同一种记录列表（每条含 `type` 键）。

        实测 fscan 的 `-f json` 会**同时**给出两路输出，形状不同，故两路都读：
          ① stdout = JSONL 流，每行一个 `{"type":"PORT"|"SERVICE", …}`；
          ② `-o <file>` = 结构化 JSON：
             `{"scan_time":…, "summary":{…}, "ports":[…], "services":[…]}`，
             其中 ports/services 的每项是
             `{"time":…, "type":…, "target":…, "status":…, "details":{…}}`
             —— 真正有用的字段（service/product/os/banner/plugin）在 `details` 里，
             必须**摊平**才能和 stdout 那路统一处理。

        两路可能重复（内容一致），去重交给调用方按语义键处理。
        """
        records: List[Dict[str, Any]] = []
        for line in (stdout or "").splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except Exception:  # noqa: BLE001 - T15: 容错路径，单行坏数据不得中断解析
                continue
            if isinstance(obj, dict) and obj.get("type"):
                records.append(obj)

        if out_file and os.path.exists(out_file):
            blob: Any = None
            try:
                with open(out_file, "rb") as fh:
                    blob = json.loads(fh.read().decode("utf-8", "replace") or "{}")
            except Exception:  # noqa: BLE001 - T15: 容错路径，落盘文件损坏不得中断解析
                audit_suppressed()
            if isinstance(blob, dict):
                for key in ("ports", "services"):
                    for item in (blob.get(key) or []):
                        if not isinstance(item, dict):
                            continue
                        flat: Dict[str, Any] = dict(item.get("details") or {})
                        flat.setdefault("type", item.get("type") or key[:-1].upper())
                        for k in ("target", "status", "host", "port", "time"):
                            if k in item and flat.get(k) is None:
                                flat[k] = item[k]
                        records.append(flat)
        return records

    async def _scan_with_fscan(self, hosts: List[str]) -> Set[int]:
        """fscan：端口扫描 + 服务/版本识别（集成 2026-10-09，thirdparty/fscan.exe）。

        ## 为什么复用 fscan 而不是继续自研
        既有 `banner_grab()`（本模块 L1190 附近）是**手写的 13 个硬编码端口**握手，
        只能给出 "HTTP/SSH/MySQL" 这类粗分类，且版本提取只有 SSH/MySQL 两条正则。
        fscan 实测能在同一轮扫描里直接给出 `service` / `product` / `os` / `server` /
        `title` / `banner` / `plugin`，例如
        `{"service":"smb","banner":"SMBv2 Windows 11 (Build 26100) LYK"}`（能出 OS 版本），
        并自带 smb / findnet / webtitle 等识别插件。这是"直接复用 git 里的开源成品"
        而非自研的典型场景（用户 2026-10-09 明确要求：全部自己写太浪费 token）。

        ## 安全姿势（**本方法最重要的部分，改动前务必读**）
        fscan 同时是一个内网**利用**工具：Redis 写文件/写计划任务、反弹 shell、
        pass-the-hash、口令爆破、POC 利用、载荷投放、键盘记录、持久化。
        本平台只取它的**只读发现**能力，故在调用点显式关闭全部影响性面
        （与 `core/danger_guard.py` 的 `params` 黑名单构成双保险）：
          -nobr    关口令爆破（SSH/SMB/WinRM/MSSQL/Redis/PostgreSQL）
          -nopoc   关 POC 扫描（含 MS17-010 等利用探测）
          -noredis 关 Redis 利用（写文件/写计划任务/反弹 shell）
          -np      关 ICMP 前置存活探测（存活判定由既有 `_ping_host` 负责，避免重复发包）
        ⇒ 剩余行为只有：TCP 连接 + 协议握手 + 读取 banner。**不含任何写操作。**

        绝不允许在本方法的 args 里出现下列旗标（danger_guard 会拦，但这里是第一道）：
          -rwf -rwc -rwp -rs -rf -rsh -sc -win-pe -persistence-file
          -keylog-output -local -hash -hashf -full -pocname -pocpath -dns
          -user -usera -userf -pwd -pwda -pwdf -upf -sshkey -download-url -download-path
          -fsh-port -start-socks5
        `tests/test_fscan_integration.py` 会 AST 断言本方法不含这些旗标。

        ## 输出形状（实测，`-f json`）
          {"type":"PORT","target":"127.0.0.1","status":"open","host":"127.0.0.1","port":445}
          {"type":"SERVICE","target":"127.0.0.1:445","status":"identified","host":"127.0.0.1",
           "port":445,"service":"microsoft-ds","product":"Microsoft Windows SMB2",
           "os":"Windows","banner":"…","plugin":"smb"}
        只采信 `type == "PORT"` 且 `status == "open"` 的项（**不看 status 就会把
        closed 端口当开放端口** —— 与 nmap 解析那次的
        `docs/records/incidents/2026-09-17-tool-flag-semantics-mismatch.md` 是同一类坑）；
        SERVICE 项收进 `self.fscan_services`，端口集合的对外契约不变。
        """
        if not tool_available("fscan"):
            return set()

        self.fscan_services = []
        tmp_hosts = ""
        tmp_out = os.path.join(TMP_DIR, f"fscan_{uuid.uuid4().hex[:8]}.json")
        records: List[Dict[str, Any]] = []
        try:
            with tempfile.NamedTemporaryFile(
                mode="w+", delete=False, suffix=".txt", encoding="utf-8"
            ) as f:
                for h in hosts:
                    f.write(str(h) + "\n")
                tmp_hosts = f.name

            result = await run_tool(
                "fscan",
                args=[
                    "-hf", tmp_hosts,
                    "-p", str(self.ports),
                    "-nobr", "-nopoc", "-noredis", "-np",
                    "-nocolor", "-nopg", "-silent",
                    "-f", "json",
                    "-o", tmp_out,
                ],
                timeout=600,
            )
            code = result.get("returncode", -1)
            if code not in (0, None):
                # fscan 在"扫到东西"时也可能给非 0 退出码，输出仍有效 ⇒ 记 debug 不丢弃
                logger.debug(f"  [~] fscan 退出码 {code}，继续解析已产出的输出")
            records = self._fscan_records(result.get("stdout") or "", tmp_out)
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"fscan 扫描异常: {e}")
            return set()
        finally:
            for _p in (tmp_hosts, tmp_out):
                if _p and os.path.exists(_p):
                    try:
                        os.unlink(_p)
                    except Exception:  # noqa: BLE001 - T15: 容错路径
                        audit_suppressed()

        ports: Set[int] = set()
        seen_svc: Set[tuple] = set()
        for rec in records:
            rtype = str(rec.get("type") or "").upper()
            if rtype == "PORT":
                if str(rec.get("status") or "").lower() != "open":
                    continue
                try:
                    ports.add(int(rec.get("port")))
                except (TypeError, ValueError):
                    continue
            elif rtype == "SERVICE":
                try:
                    pno = int(rec.get("port"))
                except (TypeError, ValueError):
                    pno = 0
                key = (str(rec.get("host") or rec.get("target") or ""), pno,
                       str(rec.get("service") or ""))
                if key in seen_svc:
                    continue
                seen_svc.add(key)
                self.fscan_services.append(rec)

        if ports:
            logger.info(
                f"  [+] fscan 发现 {len(ports)} 个开放端口、"
                f"{len(self.fscan_services)} 条服务指纹"
            )
        return ports

    async def scan_services(self, hosts: List[str]) -> List[Dict[str, Any]]:
        """返回 fscan 的服务指纹（`service`/`product`/`os`/`server`/`title`/`banner`）。

        与 `scan()` 分开是为了不动端口扫描的既有契约；调用方拿到端口后若还要
        服务信息，直接消费本方法的返回。工具不可用时返回空列表（**不编造**）。
        """
        await self._scan_with_fscan(hosts)
        return list(self.fscan_services)

    async def _scan_socket(self, host: str, port: int, timeout: float = 1.0) -> bool:
        """异步 socket 连接测试"""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=timeout
            )
            writer.close()
            await writer.wait_closed()
            return True
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return False

    #: 具备解析器的端口扫描后端 —— 治理能力链上的候选须在此列才允许真正调度
    #: 2026-10-09 加入 fscan（thirdparty/fscan.exe）：它此前全项目零引用，
    #: 但实测能一轮同时给出开放端口 + service/product/os/server/title 指纹，
    #: 覆盖面远超手写的 banner_grab。安全剖面见 `_scan_with_fscan` docstring。
    _PORT_BACKENDS = ("rustscan", "nmap", "fscan")

    def _port_scan_order(self) -> List[str]:
        """端口扫描候选顺序：用户显式指定优先，其后接治理能力链（跳过无解析器者）。

        ⚠️ 2026-09-18：这是**能力链第一次真正参与调度**（此前 `resolve_capability`
        只被诊断消费，"声明了降级链"实际不存在）。语义：
          ① settings.port_scan_tool 显式指定且可用 → 排第一（保持既有行为兼容）；
          ② 治理目录 `capabilities.port_scan.candidates` 里其余"可用且健康"的候选依次排后；
          ③ 链上**没有对应解析器**的候选（如 naabu 输出 JSONL）**不擅自调度** ——
             否则会得到"执行成功但解析为空"的假结果，比不降级更糟（静默漏报）。
        """
        order: List[str] = []
        if self.tool in self._PORT_BACKENDS and tool_available(self.tool):
            order.append(self.tool)
        try:
            from vulnclaw.core.tool_governance import get_governance

            for cand in get_governance().resolve_capability("port_scan"):
                name = cand.get("tool")
                if not name or cand.get("builtin") or name in order:
                    continue
                if not cand.get("usable"):
                    logger.debug(f"  [~] port_scan 候选 {name} 不可用/已降级，跳过")
                    continue
                if name not in self._PORT_BACKENDS:
                    logger.debug(f"  [~] port_scan 候选 {name} 暂无输出解析器，跳过")
                    continue
                order.append(name)
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"  [~] 能力链解析失败（照常走内置 socket 兜底）: {exc}")
        return order

    async def _scan_with(self, name: str, hosts: List[str]) -> Set[int]:
        """按工具名分派（供能力链驱动的降级路径使用）。"""
        if name == "rustscan":
            return await self._scan_with_rustscan(hosts)
        if name == "nmap":
            return await self._scan_with_nmap(hosts)
        if name == "fscan":
            return await self._scan_with_fscan(hosts)
        return set()

    async def scan(self, hosts: List[str]) -> Set[int]:
        if not hosts:
            return set()

        # 2026-09-23：能力总开关。固定 scope / 纯 Web 黑盒目标（如赏金项目）关掉可省
        # 大量非 HTTP 流量——端口扫描对这类目标基本零产出。默认 True 保持原行为。
        if not settings.enable_port_scan:
            logger.info("  [~] 端口扫描已关闭（ENABLE_PORT_SCAN=0），跳过")
            return set()

        # 2026-09-18：由「单点分派 + 硬编码回退」改为「治理能力链驱动的真降级」：
        # 候选依次尝试，任一拿到开放端口即返回；全部无果才回退内置 socket 探测。
        for _name in self._port_scan_order():
            got = await self._scan_with(_name, hosts)
            if got:
                return got
            logger.info(f"  [~] {_name} 未返回开放端口，尝试下一候选...")

        # ICMP 前置存活检查（尽力而为；ping 失败不阻断，回退全量 TCP 探测）
        alive_hosts = []
        for host in hosts:
            if await self._ping_host(host):
                alive_hosts.append(host)
        if alive_hosts:
            hosts = alive_hosts

        # 降级：异步 socket 扫描
        #   - asyncio.Semaphore(200) 限制并发，避免被防火墙判定为 DoS
        #   - 随机 jitter 0.1~0.5s 打散请求节奏
        logger.info("  [~] nmap 未安装或不可用，使用内置异步 socket 扫描...")
        ports_set = set()
        port_list = [int(p.strip()) for p in self.ports.split(",") if p.strip().isdigit()]
        if not port_list:
            return ports_set
        semaphore = asyncio.Semaphore(settings.recon_port_scan_semaphore)

        async def _probe(host: str, port: int) -> bool:
            async with semaphore:
                await asyncio.sleep(random.uniform(0.1, 0.5))
                return await self._scan_socket(host, port, timeout=settings.recon_port_probe_timeout)

        results = await asyncio.gather(
            *(_probe(h, p) for h in hosts for p in port_list),
            return_exceptions=True,
        )
        for idx, result in enumerate(results):
            if result is True:
                ports_set.add(port_list[idx % len(port_list)])
        return ports_set

    @staticmethod
    async def _ping_host(host: str) -> bool:
        """ICMP 存活探测（尽力而为，失败返回 True 走 TCP 兜底）。"""
        try:
            loop = asyncio.get_running_loop()
            return await asyncio.wait_for(
                loop.run_in_executor(None, PortScanner._ping_sync, host),
                timeout=settings.recon_ping_wait_s,
            )
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return True

    @staticmethod
    def _ping_sync(host: str) -> bool:
        try:
            import subprocess
            cmd = ["ping", "-n", "1", "-w", "500", host] if os.name == "nt" else ["ping", "-c", "1", "-W", "1", host]
            result = subprocess.run(cmd, capture_output=True, timeout=2)
            return result.returncode == 0
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return True


# ===== 对外接口（同步包装，保持兼容） =====
def port_scan(ip: str, compliant: bool = True) -> List[int]:
    """
    端口扫描，返回开放端口列表（同步包装）。

    修复：
      - 严格区分"当前线程有没有在运行的事件循环"
      - 如果当前在 async 线程（被 run_in_executor/to_thread 从主协程池丢进来），
        直接在当前线程用 asyncio.run() 开一个新的独立事件循环；
        避免调用 asyncio.get_event_loop() 触发 Deprecation / 或拿到外层 loop
        导致 "There is no current event loop in thread 'asyncio_0'"。
    """
    def _run_async_scan(target: str) -> Set[int]:
        # 跑在新线程，自己创建一个独立 loop
        try:
            return asyncio.run(PortScanner().scan([target]))
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.warning(f"  ⚠️ PortScanner.scan 内部异常: {e}")
            return set()

    try:
        # 先判断当前线程是否存在运行的 loop
        asyncio.get_running_loop()
        # 有正在运行的 loop：必须开一个新线程执行 asyncio.run
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(_run_async_scan, ip)
            ports = future.result(timeout=300)
    except RuntimeError:
        # 没有运行中的 loop：直接 asyncio.run
        ports = _run_async_scan(ip)
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        logger.warning(f"  ⚠️ 端口扫描外层异常: {e}")
        ports = set()

    return sorted(list(ports or []))


def port_scan_detailed(ip: str, compliant: bool = True) -> List[Dict[str, Any]]:
    """端口扫描详细版（含 Banner）"""
    ports = port_scan(ip, compliant)
    details = []
    for port in ports:
        detail = banner_grab(ip, port)
        details.append(detail)
    return details


def banner_grab(ip: str, port: int, timeout: int = 3) -> Dict[str, Any]:
    """抓取 Banner（同步，保持原样）"""
    result = {"port": port, "service": "unknown", "banner": "", "version": ""}
    service_handlers = {
        21: ("FTP", b"220"),
        22: ("SSH", b""),
        23: ("Telnet", b""),
        25: ("SMTP", b"HELO\r\n"),
        80: ("HTTP", b"HEAD / HTTP/1.0\r\n\r\n"),
        443: ("HTTPS", b"HEAD / HTTP/1.0\r\n\r\n"),
        3306: ("MySQL", b"\x00\x00\x00\x0a\x0a\x00\x00\x00\x00\x00\x00\x00"),
        5432: ("PostgreSQL", b"\x00\x00\x00\x08\x04\xd2\x16\x2f"),
        6379: ("Redis", b"PING\r\n"),
        27017: ("MongoDB", b""),
        3389: ("RDP", b""),
        5900: ("VNC", b""),
    }
    try:
        import socket
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((ip, port))
        if port in service_handlers:
            send_data = service_handlers[port][1]
            if send_data:
                sock.send(send_data)
        banner = sock.recv(1024).decode(errors='ignore').strip()
        sock.close()
        if banner:
            result["banner"] = banner
            if port in service_handlers:
                result["service"] = service_handlers[port][0]
            # 版本提取（简化）
            if "SSH" in banner:
                match = re.search(r'SSH-([\d.]+)', banner)
                if match:
                    result["version"] = match.group(1)
            elif "MySQL" in banner:
                match = re.search(r'(\d+\.\d+\.\d+)', banner)
                if match:
                    result["version"] = match.group(1)
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        result["banner"] = f"Error: {str(e)}"
    return result


__all__ = ['PortScanner', 'port_scan', 'port_scan_detailed', 'banner_grab']

# ============================================================
# 合并自: modules/endpoint_collector.py
# ============================================================

# modules/endpoint_collector.py
"""
端点自动收集器 - 整合子域名爬取、历史数据、JS端点，统一去重
修复：保留 .json/.xml 等标准 API 后缀
"""
from urllib.parse import urljoin, urlparse, urlunparse  # noqa: E402 - 刻意的 env/sys.path 前置之后再 import


# ============================================================
# E3.3: 纯 HTTP 兜底爬虫——零外部工具依赖（方案③）
# 外部工具（waybackurls/gau/gospider/katana 等）缺失或失效时，
# 仍能从主站 HTML 提取站内链接，保证端点收集不归零。
# ============================================================
_LINK_ATTR_RE = re.compile(r'(?:href|src|action|data-src)\s*=\s*["\']([^"\']+)["\']', re.I)
_SRCSET_RE = re.compile(r'srcset\s*=\s*["\']([^"\']+)["\']', re.I)


def _extract_links_from_html(html: str) -> list:
    """从 HTML 提取候选链接：href/src/action/data-src + srcset 逗号列表。

    纯正则、零依赖；供 _fallback_crawl 在外部工具全部不可用时兜底。
    """
    links = []
    for m in _LINK_ATTR_RE.finditer(html or ""):
        links.append(m.group(1))
    for m in _SRCSET_RE.finditer(html or ""):
        for part in m.group(1).split(","):
            cand = part.strip().split(" ")[0] if part.strip() else ""
            if cand:
                links.append(cand)
    return links


def _normalize_url(base: str, link: str) -> str:
    """相对链接解析为同协议绝对 URL；过滤伪协议与锚点，去 fragment，返回规范化 URL 或空串。"""
    link = (link or "").strip().strip('"').strip("'")
    if not link or link.startswith(("#", "mailto:", "tel:", "javascript:", "data:", "about:")):
        return ""
    if link.startswith("//"):
        link = f"{urlparse(base).scheme}:{link}"
    try:
        if not link.startswith(("http://", "https://")):
            link = urljoin(base, link)
        u = urlparse(link)
        if u.scheme not in ("http", "https"):
            return ""
        return urlunparse((u.scheme, u.netloc, u.path, u.params, u.query, ""))
    except ValueError:
        return ""



def _scope_filter_urls(urls):
    """按 allowed_scope 过滤 URL 列表（未配置 scope ⇒ 原样返回，零行为变化）。

    2026-09-20（合规收敛）：外部工具 katana/rad/gospider 的目标来自子域枚举结果，
    它们**不经过** E5 客户端，所以会把请求打到子域/外部域 —— 官方 scope 无通配符时属越界。
    在**喂给工具之前**过滤，保证外部工具也只能碰授权主机。
    未来要放开子域：把 `.env` 的 `ALLOWED_SCOPE` 写成 apex（`X.com`）或 `*.X.com` 即可，
    平台与工具同一口径（`url_in_scope` 同时被客户端与工具两侧使用）。
    """
    try:
        from vulnclaw.core.http_client import url_in_scope
    except Exception:  # noqa: BLE001 - 导入失败按不过滤处理（绝不因合规钩子丢目标）
        return list(urls)
    out = []
    for u in urls:
        try:
            if url_in_scope(u):
                out.append(u)
        except Exception:  # noqa: BLE001
            out.append(u)
    return out


class EndpointCollector:
    def __init__(self, session=None, burp_client=None):
        self.session = session
        self.burp_client = burp_client
        self.cdn_info = None
        self._tool_stats = {
            "waybackurls": {"available": False, "found": 0},
            "gau": {"available": False, "found": 0},
            "katana": {"available": False, "found": 0},
            "waybackrobots": {"available": False, "found": 0},
            "gospider": {"available": False, "found": 0},
            "cdncheck": {"available": False, "found": 0},
            "unfurl": {"available": False, "found": 0},
            "fff": {"available": False, "found": 0},
            "anew": {"available": False, "found": 0},
            "rad": {"available": False, "found": 0},
        }

    def _check_tool(self, tool_name: str) -> bool:
        # 必须用 tool_available，不能用 shutil.which：第三方工具（如 gospider 在
        # thirdparty/gospider/ 下）不在系统 PATH，shutil.which 会判 False 把它静默跳过，
        # 而 tool_available 与 run_tool 同解析口径，能命中 thirdparty 下的二进制。
        return tool_available(tool_name)

    async def collect(self, target_domain: str, subdomains: List[str],
                      js_endpoints: List[str], max_subdomains: int = 50) -> Set[str]:
        """
        收集所有端点，返回去重后的URL集合
        修复：不再丢弃 .json/.xml 等标准 API 后缀
        """
        all_endpoints = set()

        self.cdn_info = await self._detect_cdn(target_domain)

        for ep in js_endpoints:
            if self._is_valid_endpoint(ep):
                if ep.startswith(('http://', 'https://')):
                    all_endpoints.add(ep)
                elif ep.startswith('/'):
                    all_endpoints.add(f"https://{target_domain}{ep}")

        logger.info(f"   📊 初始 JS 端点: {len(all_endpoints)} 个")

        hist = await self._fetch_historical(target_domain)
        if hist:
            logger.info(f"      📜 历史数据新增: {len(hist)} 个")
            all_endpoints.update(hist)
        else:
            logger.warning("      ⚠️ 历史数据工具未返回结果，尝试备用爬虫...")
            fallback = await self._fallback_crawl(target_domain)
            if fallback:
                logger.info(f"      🔄 备用爬虫新增: {len(fallback)} 个")
                all_endpoints.update(fallback)

        robots = await self._fetch_robots_paths(target_domain)
        if robots:
            logger.info(f"      🤖 robots.txt 历史路径新增: {len(robots)} 个")
            all_endpoints.update(robots)

        subs_to_crawl = subdomains[:max_subdomains]
        if subs_to_crawl:
            crawled = await self._crawl_subdomains(subs_to_crawl)
            if crawled:
                logger.info(f"      🕷️ 子域名爬取新增: {len(crawled)} 个")
                all_endpoints.update(crawled)
            else:
                logger.warning("      ⚠️ 子域名爬取未返回结果，尝试备选方案...")
                _fb_n = int(settings.crawl_fallback_subdomains or 50)
                fallback = await self._fallback_crawl_subdomains(subs_to_crawl[:_fb_n])
                if fallback:
                    logger.info(f"      🔄 备选爬取新增: {len(fallback)} 个")
                    all_endpoints.update(fallback)
        else:
            logger.info("      ℹ️ 无子域名可爬取")

        if subs_to_crawl:
            gs = await self._gospider_crawl(subs_to_crawl)
            if gs:
                logger.info(f"      🕸️ gospider 爬取新增: {len(gs)} 个")
                all_endpoints.update(gs)

        # 2026-09-17 接线：rad 浏览器爬虫（此前只在治理目录声明、无调用）。
        # 放在 gospider 之后、fff 之前 —— 与其它爬虫同处"端点发现"阶段。
        rad_eps = await self._rad_crawl(subs_to_crawl)
        if rad_eps:
            logger.info(f"      🛰️ rad 爬取新增: {len(rad_eps)} 个")
            all_endpoints.update(rad_eps)

        if len(all_endpoints) < 30:
            logger.info(f"      📄 端点数量较少（{len(all_endpoints)}），尝试从主站提取链接...")
            extra = await self._extract_from_main(target_domain)
            if extra:
                logger.info(f"      📄 主站链接新增: {len(extra)} 个")
                all_endpoints.update(extra)

            ff = await self._file_ffuzz(target_domain)
            if ff:
                logger.info(f"      🗂️ 文件模糊测试新增: {len(ff)} 个")
                all_endpoints.update(ff)

        # 修复：保留 .json/.xml/.yaml 等标准 API 后缀
        filtered = {ep for ep in all_endpoints if self._is_valid_endpoint(ep, strict=False)}

        filtered = await self._dedup_with_anew(filtered)

        unfurl_stats = await self._unfurl_stats(filtered)
        if unfurl_stats:
            logger.info(f"      🧩 unfurl 解析: {len(unfurl_stats)} 个唯一 host, {len(filtered)} 个端点")

        # SP14.1-B：参数挖掘钩子（默认关，开启后结果入池供任务生成消费）
        await self.mine_hidden_params(filtered)

        self._log_tool_stats()

        if filtered:
            logger.info(f"   ✅ 端点收集完成: 共 {len(filtered)} 个唯一端点（过滤后）")
        else:
            logger.warning("   ⚠️ 端点收集完成: 0 个有效端点（请检查外部工具是否可用）")

        return filtered

    def _is_valid_endpoint(self, ep: str, strict: bool = False) -> bool:
        """
        检查端点是否有效
        strict=True: 过滤静态资源扩展（默认）
        strict=False: 仅过滤明显无效的，保留 .json/.xml 等 API 后缀
        """
        if not ep or not isinstance(ep, str):
            return False

        # 2026-09-20 **合规收敛**：端点必须落在 allowed_scope 内。
        #   动机：外部工具（katana/rad/gospider/ffuf…）不受 E5 客户端约束，会自行爬到
        #   子域/外部域；而官方 scope 常无通配符（如仅 `https://www.X/`）⇒ 那些属越界。
        #   这里放在**端点入库的唯一收口**上，工具产出与爬虫产出一起被约束。
        #   零行为变化：未配置 scope 时 `url_in_scope` 恒 True；
        #   未来要放开子域：只改 `.env ALLOWED_SCOPE`（写 apex `X.com` 或 `*.X.com`），
        #   平台客户端与外部工具**同一口径**，不会两套漂移。
        try:
            from vulnclaw.core.http_client import url_in_scope as _url_in_scope

            if not _url_in_scope(ep):
                return False
        except Exception:  # noqa: BLE001 - 合规钩子异常绝不丢端点
            pass

        ep_lower = ep.lower()

        # 核心静态资源（必须过滤）
        static_exts = {
            '.css', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico',
            '.woff', '.woff2', '.ttf', '.eot', '.mp3', '.mp4', '.webp',
            '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.zip', '.tar', '.gz',
            '.min.js', '.min.css'
        }

        # 如果是严格模式，过滤 .js 和 .json
        if strict:
            static_exts.add('.js')
            static_exts.add('.json')
            static_exts.add('.xml')
            static_exts.add('.yaml')
            static_exts.add('.yml')
            static_exts.add('.txt')

        for ext in static_exts:
            if ep_lower.endswith(ext):
                return False

        if len(ep) < 3:
            return False

        if ep.startswith(('http://', 'https://', '/')):
            return True

        return False

    def _log_tool_stats(self):
        available = sum(1 for s in self._tool_stats.values() if s["available"])
        total = len(self._tool_stats)
        if available < total:
            logger.warning(f"      ⚠️ 工具可用性: {available}/{total} 个工具可用")
            for name, stats in self._tool_stats.items():
                status = "✅" if stats["available"] else "❌"
                logger.warning(f"         {status} {name}: {'可用' if stats['available'] else '不可用'} (发现 {stats['found']} 个)")

    def _log_tool_state(self, name: str, state: str, detail: str = "") -> None:
        """记录单工具三态（写入 _tool_stats['state']），供汇总处显式展示。

        状态语义（**empty 与 error 绝不合并**）：
          · ok      —— 执行成功且有结果
          · empty   —— 执行成功但零输出（**多为数据源不可达**，不是"目标没有数据"）
          · error   —— 执行失败（rc≠0 / 异常 / 静默超时）
          · missing —— 未安装

        `empty` 是最危险的一态：rc=0、无 stderr，看起来"跑过了但没结果"，
        极易被误读为"目标干净"。故此处显式告警，不再静默返回空。
        """
        st = self._tool_stats.setdefault(name, {"available": False, "found": 0})
        st["state"] = state
        if detail:
            st["detail"] = detail
        if state == "empty":
            logger.warning(
                f"         ⚠️ {name} 执行成功但零结果 —— 数据源可能不可达"
                f"（不等于目标无历史数据）")
        elif state == "error":
            logger.debug(f"         {name} 执行失败: {detail}")
        elif state == "missing":
            logger.debug(f"         {name} 未安装")

    async def _fetch_historical(self, domain: str) -> Set[str]:
        """历史 URL 收集（waybackurls + gau）。

        见 docs/records/incidents/2026-09-18-archive-tools-silent-empty.md —— 两者依赖公网归档服务，不可达时 **rc=0 + 空 stdout 静默返回空**，历史上因此把"没拿到"误当"目标没有"。故逐工具三态记录（见 `_log_tool_state`）并在可用性汇总中显式列出。

        注：此处**刻意写成两行显式调用**（而非 for 循环）—— 工具名保持字符串字面量，
        以支撑 `tests/test_tool_wiring_regressions.py` 的"声明 ↔ 接线"静态守卫。
        """
        urls: Set[str] = set()
        urls |= await self._fetch_one_historical("waybackurls", domain)
        urls |= await self._fetch_one_historical("gau", domain)
        return urls

    async def _fetch_one_historical(self, tool: str, domain: str) -> Set[str]:
        """单工具历史 URL 拉取（三态记录，语义见 `_log_tool_state`）。"""
        urls: Set[str] = set()
        if not self._check_tool(tool):
            self._log_tool_state(tool, "missing")
            return urls
        args = [domain]
        if tool == "gau":
            # 见 docs/records/incidents/2026-09-18-archive-tools-silent-empty.md —— 不带 `--providers` 时 gau 全源查询，而 wayback 源（web.archive.org）在多环境下不可达 ⇒ gau 卡在不可达源上且返回空（看起来像"目标没有历史 URL"）。默认排除 wayback（见 settings.gau_providers），归档可达时用环境变量开回。
            _prov = str(settings.gau_providers or "").strip()
            if _prov:
                args += ["--providers", _prov]
        self._tool_stats[tool]["available"] = True
        try:
            result = await run_tool(tool, args=args)
        except Exception as e:  # noqa: BLE001
            self._log_tool_state(tool, "error", str(e))
            return urls
        if not result.get("success"):
            self._log_tool_state(
                tool, "error",
                str(result.get("stderr") or result.get("error") or "rc!=0")[:160])
            return urls
        count = 0
        for line in result.get("stdout", "").splitlines():
            if line.strip() and line.startswith('http'):
                urls.add(line.strip())
                count += 1
        self._tool_stats[tool]["found"] = count
        self._log_tool_state(tool, "ok" if count else "empty")
        return urls

    async def _fallback_crawl(self, domain: str, max_depth: int = None, max_urls: int = None) -> Set[str]:
        """纯 HTTP 兜底爬虫：零外部工具依赖，从主站出发 BFS 提取站内链接。

        解析 href/src/action/data-src/srcset 四类属性 + 站内同域跟随，
        总量/深度受限，保证任何环境下端点收集不归零。
        """
        # 2026-09-27：上限改为可配置（原硬编码 2/30，对大站几乎爬不到东西）
        if max_depth is None:
            max_depth = int(settings.crawl_fallback_max_depth or 3)
        if max_urls is None:
            max_urls = int(settings.crawl_fallback_max_urls or 300)
        urls = set()
        try:
            import aiohttp
        except ImportError:
            return urls
        base = domain if domain.startswith(("http://", "https://")) else f"https://{domain}"
        base_host = urlparse(base).netloc.lower()
        # 2026-09-20：自建会话必须显式带上当前代理，否则这部分流量**绕过 Burp**
        # （真扫实证：归档里出现直连公网 IP 的请求，Burp 历史里看不到）。
        from vulnclaw.core.utils import active_proxy as _active_proxy
        _px = _active_proxy()
        try:
            async with aiohttp.ClientSession() as sess:
                seen = set()
                frontier = [base]
                for _depth in range(max_depth):
                    next_frontier = []
                    for page in frontier:
                        if len(urls) >= max_urls or page in seen:
                            continue
                        seen.add(page)
                        try:
                            async with sess.get(page, timeout=10, ssl=False, proxy=_px) as resp:
                                if resp.status != 200:
                                    continue
                                html = await resp.text()
                                for link in _extract_links_from_html(html):
                                    norm = _normalize_url(page, link)
                                    if not norm or urlparse(norm).netloc.lower() != base_host:
                                        continue
                                    if self._is_valid_endpoint(norm, strict=False):
                                        if len(urls) >= max_urls:
                                            continue
                                        urls.add(norm)
                                        next_frontier.append(norm)
                        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                            continue
                    if not next_frontier:
                        break
                    frontier = next_frontier[:max_urls]
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"备用爬虫失败: {e}")
        return urls

    async def _crawl_subdomains(self, subdomains: List[str]) -> Set[str]:
        """katana: 主动爬取子域端点（**并发 + 限流**）。

        ⚠️ 2026-09-17 编排优化：原实现是 `for sub in subdomains[:30]` 内逐个
        `await run_tool(...)` —— **30 次完全串行**，最坏耗时 = 30 × run_tool 超时
        （tools.yaml 里 katana timeout=120s ⇒ 理论最坏约 1 小时），是整条端点收集链
        上最大的时间黑洞。改为 asyncio.gather + Semaphore(5)：
        墙钟降到约 1/5，同时用信号量约束对目标站的并发压力
        （与 recon 子域收集处的 `asyncio.gather` 并发风格保持一致）。
        """
        endpoints: Set[str] = set()
        if not self._check_tool("katana"):
            self._tool_stats["katana"]["available"] = False
            return endpoints
        self._tool_stats["katana"]["available"] = True

        targets = [f"https://{sub}" if not str(sub).startswith("http") else str(sub)
                   for sub in subdomains[:30]]
        # 合规收敛（2026-09-20）：katana 不经过 E5 客户端 ⇒ 目标先用 scope 过滤，
        # 避免把请求打到越界子域（官方 scope 无通配符时属越界）。
        targets = _scope_filter_urls(targets)
        if not targets:
            logger.info("         katana 目标全部不在 allowed_scope 内，跳过（合规收敛）")
            return endpoints

        sem = asyncio.Semaphore(settings.recon_crawl_semaphore)

        async def _katana_extra_args(url: str) -> List[str]:
            """外部爬虫的"同出路"参数：代理 + 目标 Cookie。

            见 docs/records/incidents/2026-09-19-external-crawler-same-egress.md —— 平台自身 HTTP 走 `.env PROXY`（Burp）且带会话 Cookie，而 katana 这类外部子进程**默认直连、不带 Cookie** ⇒ Cloudflare 站上被拦/挑战，实测 `katana 超时(45s)` 连击、`rad 连败 13 次`、子域爬取端点近乎归零。故有代理就传 `-proxy`（流量同时进 Burp），并把共享会话对该主机应发的 Cookie 一并带上，让爬虫与手工测试同认证态。任何取用失败都只少一个参数，绝不因此让爬虫整体失败。
            """
            extra: List[str] = []
            try:
                _px = (settings.proxy or "").strip()
                if _px:
                    extra += ["-proxy", _px]
            except Exception:  # noqa: BLE001
                audit_suppressed()
            try:
                from yarl import URL as _YURL

                from vulnclaw.core.utils import get_shared_session
                _sess = await get_shared_session()
                _ck = _sess.cookie_jar.filter_cookies(_YURL(url))
                if _ck:
                    _hdr = "; ".join(f"{k}={v.value}" for k, v in _ck.items())
                    if _hdr:
                        extra += ["-H", f"Cookie: {_hdr}"]
            except Exception:  # noqa: BLE001 - 无 Cookie 也照常爬（降级为匿名）
                audit_suppressed()
            return extra

        async def _one(url: str) -> Set[str]:
            got: Set[str] = set()
            async with sem:
                # ⚠️ run_tool 的 timeout 必须显式给，不能用 tools.yaml 的默认 120s：
                #   30 目标 ÷ 5 并发 = 6 波 × 120s ≈ 720s，**超过 recon 阶段的自适应
                #   预算**（单目标 480s；多目标 240×N 封顶 1920s，见
                #   orchestrator._recompute_phase_budget），会让整个静态收割被外层
                #   asyncio.wait_for 整体砍掉 —— 那样连已经爬到的部分都拿不到。
                #   45s × 6 波 ≈ 270s，能装进 recon 预算（内层 < 外层）。
                #   注：args 里的 `-timeout 15` 是 katana 的【单请求】超时，不限制总时长。
                #   见 docs/records/incidents/2026-09-19-external-crawler-same-egress.md ——
                #   CF 站实测 45s 常被拦到超时 ⇒ 单请求超时压到 10s、总时长放宽到 60s
                #   （6 波 ≈ 360s，仍 < recon 预算 480s）；`-o` 落盘输出 —— **超时也不再丢已
                #   爬到的端点**：katana 60s 被掐断 ⇒ success=False，旧代码直接 `return got`
                #   把 stdout 里已爬到的端点全部丢弃，而 Burp 代理历史里同期有几百条 katana
                #   请求 ⇒ "爬了但端点归零"。故无论成功/超时都从"stdout + 输出文件"两侧回收。
                import os as _os
                import tempfile as _tempfile
                _kat_out = _os.path.join(
                    _tempfile.gettempdir(),
                    f"katana_{abs(hash(url)) & 0xFFFFFFFF:x}.jsonl",
                )
                result = await run_tool(
                    "katana",
                    args=["-u", url, "-d", "2", "-silent", "-timeout", "10",
                          "-o", _kat_out,
                          "-H", f"User-Agent: {settings.user_agent}",
                          *await _katana_extra_args(url)],
                    timeout=60,
                )
            # 成功/超时一视同仁地回收：stdout 优先，输出文件补齐（含被掐断时的已爬部分）
            raw_lines: List[str] = []
            if result.get("stdout"):
                raw_lines += str(result["stdout"]).splitlines()
            try:
                if _os.path.exists(_kat_out):
                    with open(_kat_out, encoding="utf-8", errors="replace") as _f:
                        raw_lines += _f.read().splitlines()
                    _os.remove(_kat_out)
            except Exception:  # noqa: BLE001 - 回收失败不影响主流程
                audit_suppressed()
            for line in raw_lines:
                line = line.strip()
                if not line:
                    continue
                ep = ""
                try:
                    data = json.loads(line)
                    # ⚠️ katana 的 JSONL 结构是
                    #     {"timestamp":..., "request":{"method","endpoint","raw"},
                    #      "response":{...}}
                    #   —— **没有顶层 "url" 字段**（实测）。端点字段在 request.endpoint；
                    #   保留 url 兜底以兼容他形。
                    ep = (data.get("url")
                          or (data.get("request") or {}).get("endpoint")
                          or "")
                except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    ep = line if line.startswith("http") else ""
                if ep and self._is_valid_endpoint(ep, strict=False):
                    got.add(ep)
            # 见 docs/records/incidents/2026-09-19-external-crawler-same-egress.md ——
            #   **超时但有产出 ⇒ 不算工具不健康**：katana 每次都超时（大站爬不完），但 `-o`
            #   回收了上万条端点；ToolGov 只按 run_tool 的 success 计失败 ⇒ 3 连败即误降级
            #   600s，把"能干活只是慢"的爬虫整轮绕过。这里用产出反证健康、复位失败计数。
            if got and not result.get("success"):
                try:
                    from vulnclaw.core.tool_governance import get_governance

                    get_governance().record_result("katana", True)
                except Exception:  # noqa: BLE001 - 治理层异常绝不影响爬取
                    audit_suppressed()
            return got

        results = await asyncio.gather(*(_one(u) for u in targets),
                                       return_exceptions=True)
        count_total = 0
        for r in results:
            if isinstance(r, BaseException):
                logger.debug(f"         katana 单目标失败: {r}")
                continue
            endpoints.update(r)
            count_total += len(r)

        self._tool_stats["katana"]["found"] = count_total
        return endpoints

    async def _fallback_crawl_subdomains(self, subdomains: List[str]) -> Set[str]:
        endpoints = set()
        try:
            import aiohttp
            from vulnclaw.core.utils import active_proxy as _active_proxy
            _px = _active_proxy()   # 2026-09-20：自建会话不得绕过 Burp
            # 2026-09-20 合规收敛：备用爬虫同样只碰 allowed_scope 内的主机
            _subs_in_scope = _scope_filter_urls(
                [f"https://{s}" if not str(s).startswith("http") else str(s) for s in subdomains[:10]]
            )
            async with aiohttp.ClientSession() as sess:
                for sub in _subs_in_scope:
                    # 过滤后已是完整 URL（含 scheme），这里兼容两种形态
                    url = sub if str(sub).startswith("http") else f"https://{sub}"
                    try:
                        async with sess.get(url, timeout=10, ssl=False, proxy=_px) as resp:
                            if resp.status == 200:
                                html = await resp.text()
                                pattern = r'(?:href|src)=["\']([^"\']+)["\']'
                                for m in re.finditer(pattern, html, re.I):
                                    link = m.group(1)
                                    if link.startswith('/'):
                                        link = f"https://{sub}{link}"
                                    if link.startswith(('http://', 'https://')):
                                        if self._is_valid_endpoint(link, strict=False):
                                            endpoints.add(link)
                    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                        continue
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"备选子域名爬取失败: {e}")
        return endpoints

    async def _extract_from_main(self, domain: str) -> Set[str]:
        urls = set()
        try:
            import aiohttp
            from vulnclaw.core.utils import active_proxy as _active_proxy
            _px = _active_proxy()   # 2026-09-20：自建会话不得绕过 Burp
            async with aiohttp.ClientSession() as sess:
                for scheme in ['https', 'http']:
                    try:
                        async with sess.get(f"{scheme}://{domain}", timeout=10, ssl=False, proxy=_px) as resp:
                            if resp.status == 200:
                                html = await resp.text()
                                pattern = r'(?:href|src)=["\']([^"\']+)["\']'
                                for m in re.finditer(pattern, html, re.I):
                                    link = m.group(1)
                                    if link.startswith('/'):
                                        link = f"{scheme}://{domain}{link}"
                                    if link.startswith(('http://', 'https://')):
                                        if self._is_valid_endpoint(link, strict=False):
                                            urls.add(link)
                                break
                    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                        continue
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            audit_suppressed()
        return urls

    async def import_to_burp(self, endpoints: Set[str], limit: int = 300):
        """把端点导入 Burp Scanner（发射后不管）。

        见 docs/records/incidents/2026-09-20-burp-scope-redline.md —— 原来只判 `_is_valid_endpoint`、**不判 scope**，会把页面/JS 里的外域绝对 URL 提交给 Burp，Burp 随之外审 scope 外资产（实测 ddfcontent 一轮出现 google.com 的 issue）。现追加 E5.1 白名单校验（`url_in_scope`；未配置白名单时放行=旧行为）。
        """
        if not self.burp_client:
            return
        valid = []
        _skipped = 0
        for ep in endpoints:
            if not self._is_valid_endpoint(ep, strict=False):
                continue
            try:
                from vulnclaw.core.http_client import url_in_scope
                if not url_in_scope(ep):
                    _skipped += 1
                    continue
            except Exception:  # noqa: BLE001 - 校验不可用时放行（不阻断既有链路）
                audit_suppressed()
            valid.append(ep)
        if _skipped:
            logger.warning(f"⚠️ Burp 导入跳过 {_skipped} 个越界端点（超出 allowed_scope）")
        for i, ep in enumerate(valid[:limit]):
            try:
                await self.burp_client.send_to_scanner(ep)
                if i % 10 == 0:
                    logger.debug(f"已导入 {i + 1}/{min(limit, len(valid))}")
            except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                logger.warning(f"导入{ep}失败: {e}")
        logger.info(f"✅ 已导入 {min(limit, len(valid))} 个端点到Burp")

    async def _detect_cdn(self, domain: str) -> Optional[str]:
        """cdncheck: 检测目标是否使用 CDN（不产出端点，记录结果到 self.cdn_info）"""
        if not self._check_tool("cdncheck"):
            logger.debug("         cdncheck 未安装")
            return None
        self._tool_stats["cdncheck"]["available"] = True
        try:
            result = await run_tool("cdncheck", args=["-i", domain])
            if result.get("success"):
                lines = [ln.strip() for ln in result.get("stdout", "").splitlines() if ln.strip()]
                if lines:
                    self._tool_stats["cdncheck"]["found"] = 1
                    info = lines[0]
                    logger.info(f"      🛡️ CDN 检测: {info}")
                    return info
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"         cdncheck 失败: {e}")
        return None

    async def _fetch_robots_paths(self, domain: str) -> Set[str]:
        """waybackrobots: 从 Wayback Machine 提取 robots.txt 中的路径并转为端点"""
        paths = set()
        if not self._check_tool("waybackrobots"):
            logger.debug("         waybackrobots 未安装")
            return paths
        self._tool_stats["waybackrobots"]["available"] = True
        try:
            result = await run_tool("waybackrobots", args=[domain])
            if result.get("success"):
                count = 0
                for line in result.get("stdout", "").splitlines():
                    p = line.strip()
                    if not p or p == "*" or p.startswith("#"):
                        continue
                    if p.startswith('/'):
                        paths.add(f"https://{domain}{p}")
                        count += 1
                self._tool_stats["waybackrobots"]["found"] = count
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"         waybackrobots 失败: {e}")
        return paths

    async def _gospider_crawl(self, subdomains: List[str]) -> Set[str]:
        """gospider: 轻量级爬虫，解析输出中的 URL（**并发 + 限流**）。

        ⚠️ 2026-09-17 编排优化：原为 `for sub in subdomains[:15]` 逐个串行 await
        （15 次串行）。与 _crawl_subdomains 同样改为 gather + Semaphore(5)。
        注意 gospider 的参数：`-s` 是 **target site**（需要一个值），
        `-d` 是 depth，`--quiet`/`--no-redirect` 见其 help（实测通过）。
        """
        endpoints: Set[str] = set()
        if not self._check_tool("gospider"):
            logger.debug("         gospider 未安装")
            return endpoints
        self._tool_stats["gospider"]["available"] = True

        targets = [f"https://{sub}" if not str(sub).startswith("http") else str(sub)
                   for sub in subdomains[:15]]
        if not targets:
            return endpoints

        sem = asyncio.Semaphore(settings.recon_crawl_semaphore)

        async def _one(url: str) -> Set[str]:
            got: Set[str] = set()
            async with sem:
                result = await run_tool(
                    "gospider",
                    args=["-s", url, "-d", "2", "--quiet", "--no-redirect"],
                )
            if not result.get("success"):
                return got
            for line in result.get("stdout", "").splitlines():
                # 行格式如 "https://host/path [200]" 或 "[javascript] https://host/x.js"
                m = re.search(r'https?://\S+', line)
                if m:
                    ep = m.group(0).rstrip('.,;]')
                    if self._is_valid_endpoint(ep, strict=False):
                        got.add(ep)
            return got

        results = await asyncio.gather(*(_one(u) for u in targets),
                                       return_exceptions=True)
        count_total = 0
        for r in results:
            if isinstance(r, BaseException):
                logger.debug(f"         gospider 单目标失败: {r}")
                continue
            endpoints.update(r)
            count_total += len(r)

        self._tool_stats["gospider"]["found"] = count_total
        return endpoints

    async def _rad_crawl(self, subdomains: List[str]) -> Set[str]:
        """rad: 浏览器爬虫（xray.cool 出品），导出抓到的请求 URL。

        ⚠️ 2026-09-17 接线：此前 rad 只在治理目录声明、**全项目零调用**。
        实测（`rad --no-banner -t https://example.com --text-output <file>`）：
          - 输出文件每行形如 `GET https://host/path` —— 是**HTTP 方法 + URL**，
            不是裸 URL 列表，故解析时用正则提取 URL 段；
          - 首次运行会在 thirdparty/ 旁生成 `rad_ca.cert` / `rad_ca.key`
            （其 MITM 代理所需，属工具自身行为）；
          - 逐目标跑，用 Semaphore(3) 限流（rad 起浏览器内核，比 katana 更重，
            故并发比 katana(5)/gospider(5) 更保守）。
        """
        endpoints: Set[str] = set()
        if not self._check_tool("rad"):
            logger.debug("         rad 未安装")
            return endpoints
        self._tool_stats["rad"]["available"] = True

        targets = [f"https://{sub}" if not str(sub).startswith("http") else str(sub)
                   for sub in subdomains[:10]]
        # 合规收敛（2026-09-20）：rad 同样不经过 E5 客户端，目标先按 scope 过滤。
        targets = _scope_filter_urls(targets)
        if not targets:
            logger.info("         rad 目标全部不在 allowed_scope 内，跳过（合规收敛）")
            return endpoints

        sem = asyncio.Semaphore(settings.recon_rad_semaphore)

        async def _one(url: str) -> Set[str]:
            got: Set[str] = set()
            # ⚠️ 这里**不能**用 mkstemp 先建出空文件：rad 的 `--text-output` 遇到
            #   **已存在**的输出文件会自动改名（等价 --auto-index，其 help 原文
            #   "if the file exists, the sequence number is automatically added to the
            #   file name"）→ 结果我们固定在原路径上读到 0 字节（实测踩到：手工用
            #   不存在的路径时正常产出 `GET https://host/`，改成 mkstemp 后恒为空）。
            #   改用"临时目录 + 尚未创建的路径"。
            #   同时用 `-c` 把 rad 自己的配置文件也钉进该临时目录 —— 否则首次运行会在
            #   **项目根**生成 rad_config.yml（实测污染工作区）。
            tmp_dir = tempfile.mkdtemp(prefix="rad_out_")
            out_path = os.path.join(tmp_dir, "urls.txt")
            try:
                async with sem:
                    await run_tool(
                        "rad",
                        args=["--no-banner",
                              "-c", os.path.join(tmp_dir, "rad_config.yml"),
                              "-t", url,
                              "--text-output", out_path],
                        timeout=60,
                    )
                if os.path.exists(out_path) and os.path.getsize(out_path) > 0:
                    with open(out_path, "r", encoding="utf-8", errors="replace") as fh:
                        for line in fh:
                            m = re.search(r'https?://\S+', line)
                            if m:
                                ep = m.group(0).rstrip('.,;]')
                                if self._is_valid_endpoint(ep, strict=False):
                                    got.add(ep)
                # 2026-09-20：同 katana —— rad 起 Chrome+MITM 天生慢，60s 常被掐断，
                #   但只要 `--text-output` 里有产出就说明"能干活"；否则 ToolGov 会
                #   误判 39 连败 → 降级 600s（真扫实证），整条 rad 能力被绕过。
                if got:
                    try:
                        from vulnclaw.core.tool_governance import get_governance

                        get_governance().record_result("rad", True)
                    except Exception:  # noqa: BLE001 - 治理层异常绝不影响爬取
                        audit_suppressed()
            except Exception as e:  # noqa: BLE001
                logger.debug(f"         rad 单目标失败: {e}")
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)
            return got

        results = await asyncio.gather(*(_one(u) for u in targets),
                                       return_exceptions=True)
        count_total = 0
        for r in results:
            if isinstance(r, BaseException):
                logger.debug(f"         rad 单目标异常: {r}")
                continue
            endpoints.update(r)
            count_total += len(r)
        self._tool_stats["rad"]["found"] = count_total
        return endpoints

    async def _file_ffuzz(self, domain: str) -> Set[str]:
        """fff: 批量请求候选路径，按响应状态码判定"路径是否存在"。

        见 docs/records/incidents/2026-09-17-tool-flag-semantics-mismatch.md —— fff（tomnomnom，"The Fairly Fast Fetcher"）**不是目录模糊工具**，真实能力是并发抓 stdin 上的 URL 列表 → 把命中 `--save-status` 的响应落到 `-o` 目录 → `<url> <status>` 打到 stdout（未给 `-o` 时默认写**当前目录**）。原实现只喂一个主页且用 `-S` 不给 `-o` ⇒ ① 产出恒为空 ② 响应文件写进工作目录污染项目根。现改为：内置路径字典拼候选 URL → 只保存"存在"类状态码 → `-o` 固定到 TMP_DIR → 从 stdout 解析 → 收尾清掉落盘响应体。
        """
        endpoints = set()
        if not self._check_tool("fff"):
            logger.debug("         fff 未安装")
            return endpoints
        self._tool_stats["fff"]["available"] = True
        # 候选路径字典（补上原注释承诺、却一直没实现的"内置常见路径"）
        words = (
            "robots.txt", "sitemap.xml", "security.txt", ".well-known/security.txt",
            ".git/config", ".git/HEAD", ".svn/entries", ".htaccess", ".env",
            ".env.local", "config.json", "web.config", "package.json", "composer.json",
            "Dockerfile", "docker-compose.yml", "phpinfo.php", "info.php", "server-status",
            "admin", "administrator", "login", "register", "console",
            "api", "api/v1", "api/v2", "graphql", "swagger.json", "openapi.json", "api-docs",
            "actuator", "actuator/health", "metrics", "health", "debug.log", "error.log",
            "backup.zip", "backup.tar.gz", "db.sql", "dump.sql", "backup",
            "uploads", "files", "static", "assets", "docs", "test",
            "wp-admin", "wp-login.php", "xmlrpc.php", "README.md", "CHANGELOG.md",
        )
        urls = [f"https://{domain}/{w.lstrip('/')}" for w in words[:BRUTE_LIMIT]]
        tmp_out = os.path.join(TMP_DIR, "_fff_out")
        try:
            result = await run_tool(
                "fff",
                # -o 必须显式给：否则 fff 把响应写到进程 CWD（项目根）
                # 用 -s 只收"路径存在"类状态码；不用 -S（那是保存全部响应，含 404 噪音）
                args=["-d", "1", "-o", tmp_out,
                      "-s", "200", "-s", "301", "-s", "302", "-s", "401", "-s", "403"],
                stdin_text="\n".join(urls),
            )
            if result.get("success"):
                count = 0
                for line in result.get("stdout", "").splitlines():
                    m = re.search(r'https?://\S+', line)
                    if m:
                        ep = m.group(0).rstrip('.,;]')
                        if self._is_valid_endpoint(ep, strict=False):
                            endpoints.add(ep)
                            count += 1
                self._tool_stats["fff"]["found"] = count
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"         fff 失败: {e}")
        finally:
            # 清理落盘的响应体，避免 TMP_DIR 长期堆积
            try:
                if os.path.isdir(tmp_out):
                    shutil.rmtree(tmp_out, ignore_errors=True)
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                audit_suppressed()
        return endpoints

    async def _unfurl_stats(self, urls: Set[str]) -> Dict[str, int]:
        """unfurl: 解析 URL 各部分，统计唯一 host 分布（不产出新端点）"""
        stats: Dict[str, int] = {}
        if not urls or not self._check_tool("unfurl"):
            return stats
        self._tool_stats["unfurl"]["available"] = True
        try:
            result = await run_tool(
                "unfurl",
                # 见 docs/records/incidents/2026-09-17-tool-flag-semantics-mismatch.md ——
                #   原用 "hosts"，但 unfurl 的 MODE 列表只有 keys / values / keypairs /
                #   domains / ...，**没有 hosts**（取 hostname 的正确模式是 `domains`）⇒
                #   unfurl 报错或无输出，下面的 host 统计恒为空。
                args=["domains"],
                stdin_text="\n".join(sorted(urls)),
            )
            if result.get("success"):
                for line in result.get("stdout", "").splitlines():
                    host = line.strip()
                    if host:
                        stats[host] = stats.get(host, 0) + 1
                self._tool_stats["unfurl"]["found"] = len(stats)
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"         unfurl 失败: {e}")
        return stats

    async def _dedup_with_anew(self, urls: Set[str]) -> Set[str]:
        """anew: 追加去重（防御性，保证输出集合无重复）"""
        if not urls or not self._check_tool("anew"):
            return urls
        self._tool_stats["anew"]["available"] = True
        try:
            result = await run_tool(
                "anew",
                # 见 docs/records/incidents/2026-09-17-tool-flag-semantics-mismatch.md ——
                #   原用 `-q`（= "quiet mode (no output at all)"）⇒ stdout 恒为空、解析永远
                #   得到空集、函数静默返回原集合（等于没接）；正确旗标是 `-d`（只把去重后的
                #   新行打到 stdout）。该 bug 此前不可见：anew 二进制一直没装，路径走不到。
                args=["-d"],
                stdin_text="\n".join(sorted(urls)),
            )
            if result.get("success"):
                deduped = {ln.strip() for ln in result.get("stdout", "").splitlines() if ln.strip()}
                if deduped:
                    self._tool_stats["anew"]["found"] = len(deduped)
                    return deduped
        except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"         anew 失败: {e}")
        return urls

    async def mine_hidden_params(self, endpoints, max_endpoints: int = 10) -> List[Dict]:
        """SP14.1-B（D3.5 参数挖掘，默认关）：对收集到的端点做隐藏参数挖掘并入池。

        开关 settings.enable_param_mining（getattr 动态读，字段由 A 线在
        settings.py 定义）；关闭/失败时返回 []，零行为变更。
        """
        if not settings.enable_param_mining:
            return []
        try:
            mined = await mine_params_for_endpoints(
                endpoints, session=self.session, max_endpoints=max_endpoints)
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"参数挖掘异常（忽略）: {exc}")
            return []
        if mined:
            written = append_param_candidates(mined)
            logger.info(f"      🔎 参数挖掘: {len(mined)} 个候选（入池 {written}）")
        return mined


def crawl_key(url: str) -> str:
    """爬虫间去重键（2026-09-19，抑制"多爬虫重复做无用功"）。

    归一化规则：scheme/host 小写、去 fragment、空 path 补 `/`；**query 保留**
    （它决定页面内容，不同 query 是不同页面，不能折叠）。
    仅用于"这一页我抓过没有"的判据，不改变返回给调用方的原始 URL 形态。
    """
    try:
        from urllib.parse import urlsplit, urlunsplit
        s = urlsplit(str(url or "").strip())
        if not s.netloc:
            return str(url or "").strip()
        path = s.path or "/"
        if len(path) > 1:
            # `/a/` 与 `/a` 折叠为同一键（同一站点两种写法极常见，属同一页面）；
            # 根路径 `/` 必须保留，不能折成空串。
            path = path.rstrip("/") or "/"
        return urlunsplit((s.scheme.lower(), s.netloc.lower(), path, s.query, ""))
    except Exception:  # noqa: BLE001 - 归一化失败退回原串（多数时候仍能命中）
        return str(url or "").strip()


async def crawl_same_origin(target: str, session=None, max_depth: int = None, max_urls: int = None, render: bool = False, crawl_hash_routing: bool = False, crawl_websocket: bool = False, ws_endpoints=None, crawled_by_us=None) -> Dict[str, List[str]]:
    from vulnclaw.config.settings import settings as _st
    if render and not _st.crawl_render_spa:
        render = False
    # 2026-09-27：深度/总量改为可配置（原硬编码 depth=2 / urls=80）。
    # 80 个 URL 对 5 万+ 场景页的 SPA 等于没爬，故默认放大到 1500 / 深度 4。
    if max_depth is None:
        max_depth = int(_st.crawl_max_depth or 4)
    if max_urls is None:
        max_urls = int(_st.crawl_max_urls or 1500)

    """同源链接爬虫：从 target 出发 BFS 跟踪同源 <a href> 链接（深度 max_depth），
    返回 端点URL -> 候选注入参数 列表（参数来自该页 query / 表单 <input name> / 相对 ?x=1 链接）。
    目的：补 endpoint 覆盖率（如 DVWA /sqli /xss），让真实漏洞端点进入引擎扫描队列。
    安全措施：同源限制、静态后缀过滤、总数上限、单请求超时、去重、异常吞掉不影响主流程。
    render=True 时优先用 playwright 渲染 JS 后爬取（D1：发现 SPA 隐藏端点/参数），
    渲染不可用则回退纯 HTTP 爬取（安全降级，行为不变）。
    """
    from urllib.parse import urlparse, urljoin, parse_qs
    from vulnclaw.core.utils import async_get
    import re as _re
    base = urlparse(target)
    origin = f"{base.scheme}://{base.netloc}"
    results: Dict[str, set] = {}
    visited = set()
    queue: List[tuple] = [(target, 0)]
    _STATIC = ('.css', '.js', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico',
               '.woff', '.woff2', '.ttf', '.pdf', '.zip', '.mp3', '.mp4')

    # 可复用渲染会话（借鉴 Scrapling 的 Fetcher 设计）：浏览器只启动一次、page 池化
    # 跨 URL 复用，替代旧实现"每个 URL 冷启动一次 chromium"。后端优先 patchright
    # （隐身，对抗反爬）→ 回退标准 playwright；两者都不可用则整体降级纯 HTTP。
    _render_session = None
    if render:
        try:
            from vulnclaw.core.render_session import open_render_session
            _render_session = await open_render_session()
        except Exception as exc:  # noqa: BLE001 - 渲染不可用一律回退 HTTP
            logger.debug(f"渲染会话不可用，回退 HTTP 爬取: {exc}")
            _render_session = None
        if _render_session is None:
            logger.debug("渲染后端不可用，本次爬取降级为纯 HTTP")
            render = False

    async def _fetch_html(url: str):
        """D1 渲染爬取：render=True 时用复用渲染会话取 DOM；失败回退纯 HTTP。"""
        if _render_session is not None:
            fetched = await _render_session.fetch(url)
            if fetched is not None:
                status, html = fetched
                # R2-A S1: 浏览器渲染流 → LiveIntake 回注（开关关时零成本短路）
                try:
                    from urllib.parse import urlparse as _up, parse_qs as _pq
                    from vulnclaw.modules.live_intake import feed_live
                    _q = _pq(_up(url).query, keep_blank_values=True)
                    feed_live(url, params={k: (v[0] if v else "") for k, v in _q.items()},
                              source="render")
                except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    logger.debug("suppressed exception (live intake render)")
                return status, html
        try:
            resp = await async_get(url, session=session, timeout=10, no_retry=True)
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return None
        if not isinstance(resp, tuple) or len(resp) < 2:
            return None
        return resp[0], (resp[1] or "")

    async def _visit(url: str, depth: int):
        _key = crawl_key(url)
        if _key in visited or len(results) >= max_urls:
            return
        visited.add(_key)
        fetched = await _fetch_html(url)
        if fetched is None:
            return
        if crawled_by_us is not None:
            # 跨爬虫去重登记：本仓爬虫**真实抓取过**这一页（参数已随 results 入库），
            # 后续爬虫（迭代探索器/兜底 HTTP）不再对同一 URL 重复请求。
            crawled_by_us.add(_key)
        status, text = fetched
        # D2: SPA hash 路由 + WebSocket 端点发现（按需启用，仅正则提取，零额外请求）
        if isinstance(text, str):
            if crawl_hash_routing:
                for hr in _re.findall(r'#/[A-Za-z0-9_./-]{1,120}', text):
                    hurl = target.split('#')[0] + hr
                    if hurl not in results:
                        results[hurl] = {k for k in parse_qs(urlparse(hr).query)}
            if crawl_websocket and ws_endpoints is not None:
                for w in _re.findall("wss?://[^\\s\"'<>()]+", text):
                    ws_endpoints.add(w)
        if status is None or status >= 400 or not isinstance(text, str):
            return
        params: set = set()
        for k in parse_qs(urlparse(url).query):
            params.add(k)
        for name in _re.findall(r'<input[^>]+name=["\']([^"\']+)["\']', text, _re.I):
            if name:
                params.add(name)
        # 相对 ?x=1 链接 → 参数记到本页
        for h in _re.findall(r'href=["\']([^"\']+)["\']', text, _re.I):
            if h.startswith('?'):
                for k in parse_qs(urlparse(h).query):
                    params.add(k)
        # 无条件记录端点（含无参端点），供 jwt/idor/weak_credential 等无参引擎使用
        results[url] = params
        if depth >= max_depth:
            return
        for h in _re.findall(r'href=["\']([^"\']+)["\']', text, _re.I):
            if not h or h.startswith(('#', 'mailto:', 'javascript:', 'tel:')):
                continue
            if h.startswith('/'):
                full = urljoin(origin + '/', h)
            elif h.startswith('http'):
                if urlparse(h).netloc != base.netloc:
                    continue
                full = h
            else:
                continue
            if crawl_key(full) in visited:
                continue
            if '?' in full:
                # 带 query 的链接：记录其参数，**并照样入队**（2026-09-19 完整性修复）。
                # 原实现只记参数、不深入 ⇒ "只能经带参链接到达的页面"永远爬不到
                # （SPA 深层路由 / 多语言切换 / 分页参数大量是这种形态）。
                # 入队后仍受既有护栏约束：max_urls 总量 + 队列上限 max_urls*3。
                for k in parse_qs(urlparse(full).query):
                    results.setdefault(full, set()).add(k)
                queue.append((full, depth + 1))
                if len(queue) > max_urls * 3:
                    return
                continue
            if full.lower().endswith(_STATIC):
                continue
            queue.append((full, depth + 1))
            if len(queue) > max_urls * 3:
                return

    head = 0
    # 消费点1：爬虫并发优先读目标请求能力探测结果（未探测/失败 → None → 原静态默认值）
    from vulnclaw.core.target_capacity_probe import get_safe_concurrency
    _cc = get_safe_concurrency() or int(_st.max_crawl_concurrency or 16)
    sem = asyncio.Semaphore(_cc)
    try:
        while head < len(queue):
            if len(results) >= max_urls:
                break
            url, depth = queue[head]
            head += 1
            async with sem:
                await _visit(url, depth)
    finally:
        # 渲染会话必须在本函数退出前关闭，否则浏览器进程会随并发扫描泄漏
        if _render_session is not None:
            try:
                await _render_session.close()
            except Exception:  # noqa: BLE001 - 关闭失败不影响已收集结果
                logger.debug("渲染会话关闭异常（忽略）")
    # 2026-09-27：上报本轮爬到的端点数，供"按目标规模自动分档请求预算"使用
    try:
        from vulnclaw.core.utils import note_target_scale
        note_target_scale(target, len(results))
    except Exception:  # noqa: BLE001 - 分档上报失败不得影响爬取结果
        pass
    return {u: sorted(p) for u, p in results.items()}


# ============================================================
# SP14.1-B / D3.5: 参数名挖掘器（词典 + 差异判定）
#
# 入池格式（SP14 接口约定，消费方 = A 线 request_feed / 参数池 / 任务生成）:
#   {"param": str, "url": str, "base_len": int, "signal": str}
#   signal: "reflected"(强，探针回显) / "diff_len"(响应长度差异) / "status_change"(状态码变化)
# 解耦：B 不 import A 的任何文件；结果写 JSONL 池文件，A 按需读取。
# 开关：getattr(settings, "enable_param_mining", False) —— 字段由 A 线在
#       settings.py 定义（热区归 A），未定义时本挖掘器保持关闭，零行为变更。
# ============================================================

# 高价值候选参数词典（可被调用方 wordlist 覆盖/扩展）
_PARAM_WORDLIST = (
    # 调试/运维（历史高危）
    "debug", "debug_mode", "test", "admin", "verbose", "trace", "trace_id",
    "log", "log_level", "show_errors", "error", "errors", "dump",
    # 身份/会话
    "user", "username", "uname", "userid", "uid", "account", "email",
    "login", "token", "secret", "key", "apikey", "api_key", "session",
    # 重定向/回跳（SSRF/开放重定向高发位）
    "redirect", "redirect_uri", "redirect_url", "return", "return_url",
    "returnTo", "next", "next_url", "goto", "continue", "callback", "cb",
    "jsonp", "url", "uri", "link", "dest", "destination", "target",
    # 文件/路径（LFI/RCE 高发位）
    "file", "filename", "filepath", "path", "dir", "folder", "doc",
    "download", "read", "cat", "load", "load_file", "include", "template",
    "tpl", "view", "render", "page", "page_id", "module", "component",
    "theme", "layout", "skin", "partial", "block", "action", "func",
    # 查询/列表
    "q", "query", "search", "keyword", "filter", "sort", "order", "by",
    "limit", "offset", "start", "end", "count", "size", "num", "page_size",
    "id", "name", "type", "category", "tag", "group", "lang", "locale",
    "format", "mode", "op", "method", "cmd", "exec", "code", "run", "eval",
    # 网络/代理（SSRF 高发位）
    "host", "site", "server", "proxy", "gateway", "forward", "referer",
    "ref", "source", "src", "origin", "remote", "fetch", "feed", "rss",
    # 业务/其他
    "api", "version", "v", "out", "output", "output_format", "export",
    "download_type", "attachment", "media", "image", "img", "photo",
    "attachment_id", "post", "post_id", "article", "news", "product",
    "item", "order_id", "invoice", "report", "chart", "data", "json",
    "xml", "preview", "edit", "update", "delete", "create", "status",
)

_PARAM_PROBE_LEGACY = "vulnclaw_p0"  # 旧固定探针值：**已废弃**，见下


def _new_probe_token() -> str:
    """生成**每次调用随机**的参数探测值。

    见 docs/records/incidents/2026-09-21-probe-token-scanner-fingerprint.md —— 原实现是固定字面量 `vulnclaw_p0`（`vulnclaw` 正是本产品名），出现在每个参数挖掘请求的 query 里（``?cat=vulnclaw_p0``…）⇒ 自带**扫描器指纹**，WAF 一条规则即可把整轮打成 429（实测 38 秒内 25 个请求全部 429，而全局 QPS 已在地板 0.5 ⇒ **与速率无关，降速治不了**）。故改成"看起来像普通 id"的随机值（`1`+6 hex），反射判定逻辑不变（比较的是同一次请求用的 token）。
    """
    import secrets as _secrets

    return "1" + _secrets.token_hex(3)

# 池文件相对根的路径（_runtime_cache/recon/param_candidates.jsonl）
_PARAM_POOL_RELPATH = ("_runtime_cache", "recon", "param_candidates.jsonl")

# 进程内 (url, param) 去重（跨多次调用不重复落池）
_PARAM_POOL_SEEN: set = set()


def param_pool_path() -> str:
    """参数候选池文件绝对路径（项目根/_runtime_cache/recon/param_candidates.jsonl）。"""
    root = os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))))
    return os.path.join(root, *_PARAM_POOL_RELPATH)


def append_param_candidates(candidates) -> int:
    """按入池格式追加写 JSONL 池（进程内去重；失败静默返回 0，绝不影响主流程）。"""
    path = param_pool_path()
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        written = 0
        with open(path, "a", encoding="utf-8") as f:
            for c in candidates or []:
                try:
                    key = (str(c["url"]), str(c["param"]))
                except (KeyError, TypeError):
                    continue
                if key in _PARAM_POOL_SEEN:
                    continue
                _PARAM_POOL_SEEN.add(key)
                f.write(json.dumps(c, ensure_ascii=False) + "\n")
                written += 1
        return written
    except OSError as exc:
        logger.debug(f"参数候选池写入失败（忽略）: {exc}")
        return 0


async def mine_params(url: str, session=None, wordlist=None,
                      max_params: int = 120, concurrency: int = 5,
                      timeout: int = 8) -> List[Dict]:
    """对单个 URL 做隐藏参数挖掘（词典 + 差异判定），返回入池格式列表。

    判定规则（低误报，逐词一轮探测）：
      - reflected:      探针值出现在响应体（强信号，参数既存在又回显）
      - diff_len:       状态码与基线一致但响应长度差 >=64（参数改变了行为）
      - status_change:  状态码变化且非 404/5xx（404 页与 5xx 多为全参数噪声）
    """
    from vulnclaw.core.utils import async_get

    url = str(url or "").strip()
    if not url or not url.lower().startswith(("http://", "https://")):
        return []
    words = list(wordlist or _PARAM_WORDLIST)[:max_params]
    if not words:
        return []

    try:
        base = await async_get(url, session=session, timeout=timeout, no_retry=True)
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"参数挖掘基线请求失败（{url}）: {exc}")
        return []
    if not isinstance(base, tuple) or len(base) < 2:
        return []
    base_status, base_text = base[0], base[1] or ""
    base_len = len(base_text)
    if not base_len and base_status in (0, None):
        return []

    sep = "&" if "?" in url else "?"
    # 2026-09-21：探针值**每次调用随机**（去扫描器指纹；见 _new_probe_token 的实测定性）
    probe_token = _new_probe_token()
    probe_url_tpl = f"{url}{sep}{{w}}={probe_token}"

    # 2026-09-24 止损智能：连续 3 个词响应与基线无差异 ⇒ 该端点忽略未知参数
    # （实测 pornbox 一端点 120 词全 200 同页=纯浪费），剩余词提前停发。
    _same_base = 0
    _stop_probing = False

    async def _probe(word: str) -> Optional[Dict]:
        nonlocal _same_base, _stop_probing
        if _stop_probing:
            return None
        try:
            resp = await async_get(
                probe_url_tpl.format(w=word), session=session,
                timeout=timeout, no_retry=True)
        except Exception:  # noqa: BLE001
            return None
        if not isinstance(resp, tuple) or len(resp) < 2:
            return None
        status, text = resp[0], resp[1] or ""
        if status in (0, 429) or (isinstance(status, int) and status >= 500):
            return None  # 目标不稳定，不可判
        if probe_token in text:
            _same_base = 0
            return {"param": word, "url": url, "base_len": base_len, "signal": "reflected"}
        if status != base_status and status != 404:
            _same_base = 0
            return {"param": word, "url": url, "base_len": base_len, "signal": "status_change"}
        if status == base_status and abs(len(text) - base_len) >= 64:
            _same_base = 0
            return {"param": word, "url": url, "base_len": base_len, "signal": "diff_len"}
        # 与基线无差异：计入连击，达阈值即停（已排队协程短路返回，不再发请求）
        _same_base += 1
        if _same_base >= 3:
            _stop_probing = True
            logger.info(f"      🛑 参数挖掘止损（{url[:80]}）：连续 {_same_base} 词响应与基线相同，剩余词停发")
        return None

    sem = asyncio.Semaphore(max(1, concurrency))
    out: List[Dict] = []

    async def _guarded(word: str) -> Optional[Dict]:
        async with sem:
            return await _probe(word)

    for r in await asyncio.gather(*(_guarded(w) for w in words)):
        if r:
            out.append(r)
    return out


async def mine_params_for_endpoints(endpoints, session=None, max_endpoints: int = 10,
                                    per_url_words: int = 120) -> List[Dict]:
    """对端点集合批量挖掘（collect 钩子入口）：挑前 max_endpoints 个 URL 逐个挖。

    自证（SP15-B）：静态资源后缀跳过、同 URL 去重（重复端点只挖一次）。
    """
    picked: List[str] = []
    seen: set = set()
    for ep in endpoints or []:
        ep = str(ep or "").strip()
        if not ep.lower().startswith(("http://", "https://")):
            continue
        if ep.lower().rsplit("?", 1)[0].rsplit(".", 1)[-1] in (
                "css", "js", "png", "jpg", "jpeg", "gif", "svg", "ico",
                "woff", "woff2", "ttf", "pdf", "zip", "mp3", "mp4"):
            continue
        if ep in seen:
            continue  # 端点去重：同 URL 只挖一次
        seen.add(ep)
        picked.append(ep)
        if len(picked) >= max_endpoints:
            break
    out: List[Dict] = []
    for u in picked:
        out.extend(await mine_params(u, session=session, max_params=per_url_words))
    return out


# ============================================================
# SP15-B / B-SP15.4: recon_brief 回灌（字段与 A 侧消费完全一致）
#
# A 侧消费（phases_taskgen）对 brief["param_mining"] 的契约：
#   _item 为 dict，读 .get("url")/.get("param")/.get("signal")/.get("base_len")；
#   url 会剥 query 由 param 注入；param 过凭据过滤；条目数过 cap(max_param_mining)。
# 本模块保证：回灌条目恒为四字段齐全的 dict，signal 在三枚举内，url 为绝对 http(s)。
# ============================================================
_PARAM_SIGNALS = ("reflected", "diff_len", "status_change")
_SIGNAL_RANK = {"reflected": 0, "diff_len": 1, "status_change": 2}


def load_param_candidates(path: str = None) -> List[Dict]:
    """读参数候选池 JSONL → 归一化列表（只留四字段齐全且合法的条目）。

    脏行（缺字段/非法 signal/非法 URL/类型错）剔除——A 侧消费零防御成本。
    """
    path = path or param_pool_path()
    out: List[Dict] = []
    try:
        if not os.path.isfile(path):
            return out
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(item, dict):
                    continue
                url = str(item.get("url") or "").strip()
                param = str(item.get("param") or "").strip()
                signal = str(item.get("signal") or "").strip()
                if not url or not param or signal not in _PARAM_SIGNALS:
                    continue
                if not url.lower().startswith(("http://", "https://")):
                    continue
                try:
                    base_len = int(item.get("base_len") or 0)
                except (TypeError, ValueError):
                    base_len = 0
                out.append({"param": param, "url": url,
                            "base_len": base_len, "signal": signal})
    except OSError as exc:
        logger.debug(f"参数候选池读取失败（忽略）: {exc}")
    return out


def param_candidates_for_host(items, target_url: str) -> List[Dict]:
    """只保留**属于该目标域**的参数池候选（宿主闸门，2026-09-22）。

    参数池文件是**全局共享、不分目标**的（见 param_pool_path），若不按域名过滤，
    其它目标（含本地靶场 127.0.0.1:8090）的历史候选会被回灌进当前扫描 ⇒
    垃圾参数 + 同一参数被反复执行（实测同一参数被执行 20~68 次）。
    取不到域名（空/非法）时**不过滤**（保持旧行为，fail-open）。
    """
    target_url = str(target_url or "").strip()
    if not target_url:
        return list(items or [])
    try:
        from urllib.parse import urlparse as _up

        _host = (_up(target_url).hostname or "").lower()
    except Exception:  # noqa: BLE001
        return list(items or [])
    if not _host:
        return list(items or [])
    _base = _host[4:] if _host.startswith("www.") else _host

    def _same_host(u: str) -> bool:
        try:
            h = (_up(str(u)).hostname or "").lower()
        except Exception:  # noqa: BLE001
            return False
        return h == _host or h == _base or h.endswith("." + _base)

    out = [c for c in (items or []) if _same_host(str((c or {}).get("url") or ""))]
    if len(out) != len(list(items or [])):
        logger.info("   [SP15.2] 参数池宿主过滤：剔除 %d 条非本目标域候选（%s）"
                    % (len(list(items or [])) - len(out), _host))
    return out


def brief_param_mining(brief: Dict, items=None, max_items: int = 0) -> List[Dict]:
    """回灌入口：把挖掘结果写入 brief["param_mining"]（幂等，可重复调用）。

    - items 缺省时自动读池（load_param_candidates）；传入时同样过归一化校验。
    - 确定性排序：reflected > diff_len > status_change（同信号按 url,param），
      保证 A 侧 cap(max_param_mining) 截断时优先留强信号。
    - max_items<=0 时不在此截断（截断权在 A 侧 cap，与"0=不限制"语义一致）。
    - 幂等：按 (url, param) 合并去重，重复调用以先出现的条目为准。
    返回写入后的 brief["param_mining"] 列表。
    """
    brief = brief if isinstance(brief, dict) else {}
    candidates = list(items) if items is not None else load_param_candidates()
    # 2026-09-22：**宿主域名闸门**。池文件是**全局共享、不分目标**的
    # （_runtime_cache/recon/param_candidates.jsonl），而旧逻辑只校验 URL scheme 与 signal
    # ⇒ 实测把本地靶场残留（`http://127.0.0.1:8090/xss?s=hello` 的 900 条）回灌进 pornbox
    # 这一轮 ⇒ 垃圾参数（`q`×38、`31d`、`6d`…）+ 同一参数被反复执行 20~68 次
    # （`<%-` 68 次 / `email` 31 次），队列虚高 900+ 且几乎全是无效请求。
    # 现在：自动读池（items 为空）时只保留**当前目标域名**下的候选。
    if items is None:
        candidates = param_candidates_for_host(
            candidates, str(brief.get("target") or brief.get("domain") or ""))
    # 归一化校验（与 load_param_candidates 同规则）
    valid: List[Dict] = []
    seen: set = set()
    for it in candidates:
        if not isinstance(it, dict):
            continue
        url = str(it.get("url") or "").strip()
        param = str(it.get("param") or "").strip()
        signal = str(it.get("signal") or "").strip()
        if not url or not param or signal not in _PARAM_SIGNALS:
            continue
        if not url.lower().startswith(("http://", "https://")):
            continue
        key = (url, param)
        if key in seen:
            continue
        seen.add(key)
        try:
            base_len = int(it.get("base_len") or 0)
        except (TypeError, ValueError):
            base_len = 0
        valid.append({"param": param, "url": url,
                      "base_len": base_len, "signal": signal})
    valid.sort(key=lambda d: (_SIGNAL_RANK[d["signal"]], d["url"], d["param"]))
    if max_items and max_items > 0:
        valid = valid[:max_items]
    # 幂等合并：与 brief 已有 param_mining 去重合并（已有条目优先）
    existing = brief.get("param_mining") or []
    exist_keys = set()
    for it in existing:
        if isinstance(it, dict):
            exist_keys.add((str(it.get("url") or ""), str(it.get("param") or "")))
    merged = list(existing) + [it for it in valid
                               if (it["url"], it["param"]) not in exist_keys]
    brief["param_mining"] = merged
    return merged


__all__ = ['EndpointCollector', 'mine_params', 'mine_params_for_endpoints',
           'append_param_candidates', 'param_pool_path', 'load_param_candidates',
           'brief_param_mining', '_PARAM_WORDLIST']
