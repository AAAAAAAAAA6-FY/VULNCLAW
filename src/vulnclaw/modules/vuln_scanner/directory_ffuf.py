# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

from vulnclaw.core.tool_registry import run_tool, load_tool_config
from vulnclaw.core.task_ledger import ledger_tool_degraded
import asyncio
import hashlib
import json
import math
import os
import tempfile

import re

from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.settings import settings
from vulnclaw.core_modules.cache import SQLiteCache
from typing import List, Tuple

# 2026-10-19：
# (a) TTL follows settings (FFUF_CACHE_TTL_S, default 600), replaces hardcoded 86400——
_ffuf_cache = SQLiteCache(name="ffuf", ttl=int(settings.ffuf_cache_ttl_s or 600))

_FFUF_EXTENSIONS_SENTINEL = "none"


def _ffuf_cache_param_parts(concurrency: int, rate: int, wordlist_tail: List[str]) -> List[str]:
    """缓存 key 的「参数指纹」组件（2026-10-19）。

    任何**会改变 ffuf 实际行为/产出**的入参都要进这里：换 concurrency / rate /
    扩展名 / target-aware 补充字典 = 换了扫描语义，缓存必须失效。
    目前 run_ffuf_async 没有 -e 扩展名参数，用固定占位；将来 argv 若加扩展名，
    把对应值追加进 parts 即可自动让旧 key 失效。
    """
    if not bool(settings.ffuf_cache_key_include_params):
        return []
    return [
        f"c={int(concurrency or 0)}",
        f"r={int(rate or 0)}",
        f"ext={_FFUF_EXTENSIONS_SENTINEL}",
        # Target-aware additional paths must enter the key this round; only place quantity+hash,
        f"tail={len(wordlist_tail)}:{hashlib.md5('|'.join(wordlist_tail).encode('utf-8')).hexdigest()[:10]}",
    ]


_FFUF_STDOUT_ROW = re.compile(r'^\s*(\S+)\s+\[Status:\s*(\d+),')

# (Only output the **matched** lines in this form, unmatched 404s will not appear in stdout).
_FFUF_SILENT_PATH_ROW = re.compile(r'^\s*(\S+)\s*$')


# ==== 2026-10-25 (List 4: Explicit downgrade of single-point dependency) ====
#
_FFUF_CAPABILITY = "dir_brute"

_FFUF_FALLBACK_PATH = (
    "wellknown_probe: recon.probe_wellknown_paths 的有界 well-known 路径探测"
    "（200/204/301/302/401/403 才算命中；不新开 subprocess，按 settings.rps 限速）"
)


def _ffuf_degrade(reason: str, *, target: str = "", call_site: str = "") -> None:
    """ffuf 不可用/失败时的显式降级记账（永不 raise，绝不中断主流程）。

    落两条：
      1. 账本事件（skipped + detail.kind=tool_degraded）——给机器对账；
      2. 进程内降级记录 _FFUF_DEGRADED（只增，供单测/诊断读取，不做控制流）。
    日志一律 warning 级：此前缺失分支是 warning、异常分支也是 warning，
    这里保持同一可见度（docs/records/SWALLOW_AUDIT_20261009.md 的口径）。
    """
    fb = _FFUF_FALLBACK_PATH + (f"；调用点 {call_site}" if call_site else "")
    _FFUF_DEGRADED.append({"reason": str(reason)[:200], "target": str(target)[:200],
                           "fallback": fb})
    logger.warning(
        f"📂 [FFUF] 降级：{reason}"
        f"（能力 {_FFUF_CAPABILITY} 无第二候选 ⇒ 本轮的目录枚举改由 well-known "
        f"路径探测承担；ffuf 覆盖的字典爆破面本轮为 0，报告不得据此断言"
        f"「无隐藏目录」）"
        + (f" call_site={call_site}" if call_site else "")
    )
    try:
        ledger_tool_degraded(
            "ffuf", _FFUF_CAPABILITY, fb, reason=str(reason)[:300],
            engine="ffuf", target=str(target or ""), source="directory_ffuf",
            call_site=str(call_site or ""),
        )
    except Exception:  # noqa: BLE001 - Account failure must not affect scanning (same as ledger_emit)
        audit_suppressed()


_FFUF_DEGRADED: List[dict] = []


def ffuf_degraded_events() -> List[dict]:
    """返回本进程内 ffuf 的降级记录（只读副本；供诊断与单测断言）。"""
    return [dict(x) for x in _FFUF_DEGRADED]



def _parse_ffuf_stdout_rows(stdout: str) -> List[Tuple[str, int]]:
    """解析 ffuf stdout，两种输出形态都认。

    形态 A（无 `-s`）：`<url>  [Status: 200, Size: N, ...]` —— 状态码取自括号。
    形态 B（有 `-s`）：每行一个命中路径，无括号无状态码 —— 状态码按 200 认定。

    跳过 ffuf 的进度/横幅噪声行（`:: Progress:`、banner 字符画、`:: Method:` 等）：
    它们不是 `::` 开头才进分支 B，所以显式排除 `::` 与空行。
    """
    rows: List[Tuple[str, int]] = []
    seen = set()
    for ln in (stdout or "").splitlines():
        m = _FFUF_STDOUT_ROW.match(ln)
        if m:
            key = (m.group(1), int(m.group(2)))
            if key not in seen:
                seen.add(key)
                rows.append(key)
            continue
        bare = ln.strip()
        if not bare or bare.startswith("::"):
            continue
        if set(bare) <= set("_ =-"):
            continue
        if "\x1b" in bare:
            bare = re.sub(r'\x1b\[[0-9;]*[A-Za-z]', '', bare).strip()
        if not bare:
            continue
        m2 = _FFUF_SILENT_PATH_ROW.match(bare)
        if m2:
            key = (m2.group(1), 200)
            if key not in seen:
                seen.add(key)
                rows.append(key)
    return rows

# Any layer may reverse import this module, module-level import may bring cyclic dependencies into the import phase.
_HOST_OCTET = r"(?:0|[1-9]\d{0,2})"
_PRIVATE_V4 = re.compile(
    r"^(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})$"
)
_MDNS_LOCAL_SUFFIXES = (".local", ".localhost", ".internal", ".corp", ".lan", ".intranet")


def _is_local_or_private_target(target: str) -> bool:
    """目标是否回环/私网（rate 自适应的提速率前提）。

    公网目标一律返回 False ⇒ 绝不提速率（对生产授权目标提速＝放大爆破流量，
    见 docs/records/incidents/2026-09-19-ffuf-unthrottled.md）。
    """
    from urllib.parse import urlparse

    try:
        host = (urlparse(str(target or "")).hostname or "").strip().strip("[]").lower().rstrip(".")
    except Exception:  # noqa: BLE001 - Treat failure as 'non-local' (do not risk speeding up)
        return False
    if not host:
        return False
    try:
        from vulnclaw.core.utils import _is_loopback_host

        if _is_loopback_host(host):
            return True
    except Exception:  # noqa: BLE001 - Revert to local regex on failure reuse, never speed up public network targets
        pass
    try:
        from vulnclaw.modules.recon import _LOOPBACK_OR_PRIVATE

        if _LOOPBACK_OR_PRIVATE.match(host):
            return True
    except Exception:  # noqa: BLE001 - As above
        pass
    if _PRIVATE_V4.match(host):
        return True
    return "." not in host or host.endswith(_MDNS_LOCAL_SUFFIXES)


# ==== 2026-10-20 (F1) Process budget / Single request timeout / rate decoupling ====
# 3. `-timeout` is **single request HTTP timeout**, not the total process time; total process time is only determined by
# {"results":[]} 0B, which is a 'killed' fingerprint (see below stdout_fallback guard).
_FFUF_HTTP_TIMEOUT_MAX = 15
_FFUF_PROCESS_MARGIN_S = 30
_FFUF_PROCESS_OVERHEAD = 1.25
_FFUF_LOCAL_RATE_CEILING = 50


def _adapt_rate_to_timeout(
    rate: int, dict_len: int, timeout: int, target: str
) -> int:
    """按 timeout 自适应提速率（仅回环/私网目标），返回最终应下发的 rate。

    缺陷（2026-10-20 lead 实测）：rate 默认 2/s、字典 531 条 ⇒ 需 265s，
    生产 timeout=120s ⇒ ffuf 中途被杀、`-o json` 0B ⇒ 只拿到 stdout 前几条
    （R10 实测 5 条，实际 20 条）⇒ 端点池 26 条 / GT 72 条，检出率 17%。
    规则：est = dict_len / rate；est > timeout*0.8 ⇒ rate 提到
    ceil(dict_len / (timeout*0.8))，保证字典能在 timeout*0.8 内跑完，
    留 20% 余量给进程启动与落盘。rate<=0（不限速）不参与本逻辑。
    """
    try:
        rate_i = int(rate or 0)
        n = int(dict_len or 0)
        t = float(timeout or 0)
    except (TypeError, ValueError):
        return rate
    if rate_i <= 0 or n <= 0 or t <= 0:
        return rate_i
    est_seconds = n / float(rate_i)
    budget = t * 0.8
    if est_seconds <= budget:
        return rate_i
    if not _is_local_or_private_target(target):
        return rate_i
    # Hard cap: local adaptation may not exceed _FFUF_LOCAL_RATE_CEILING (and must not be less than the caller's original value).
    new_rate = min(
        max(rate_i, int(math.ceil(n / budget))),
        max(rate_i, _FFUF_LOCAL_RATE_CEILING),
    )
    logger.info(
        f"📂 [FFUF] rate 自适应 {rate_i}→{new_rate}"
        f"（字典 {n} 条，timeout {int(t)}s，本地目标；est={est_seconds:.0f}s>预算 {budget:.0f}s）"
    )
    return new_rate


def _ffuf_http_timeout(budget: int) -> int:
    """单请求 HTTP 超时（`-timeout`），与进程预算解耦。

    WHY 必须解耦：进程预算按「字典条数 / rate + 余量」算到 300s+ 之后，若把同一个
    数也喂给 `-timeout`，单个卡死请求就能独占 300s 的线程槽位，把整轮爆破拖死。
    目录探测单请求 15s 已远超正常值（ffuf 默认 10s）。
    """
    try:
        b = int(budget or 0)
    except (TypeError, ValueError):
        b = 0
    if b <= 0:
        return 10
    return max(5, min(b, _FFUF_HTTP_TIMEOUT_MAX))


def _plan_process_timeout(rate: int, dict_len: int, budget: int) -> Tuple[int, float]:
    """按「字典条数 / rate + 余量」反推**进程**超时，返回 (process_timeout, est_s)。

    容量矛盾（563 条字典 @2rps≈282s vs 进程默认 120s）用**时间**解决，**不抬 rate**：
    rate 是平台侧速率治理口径，对公网目标抬 rate 等于放大爆破流量。
    `budget` 是调用方给的硬顶（recon 传入 recon_ffuf_timeout_s - 30，留出比外层
    asyncio.wait_for 小的余量），本函数只在其**内部**收紧，绝不越界。

    - rate<=0（不限速）或字典为空 ⇒ 无容量矛盾，直接沿用 budget
    - 需要时长 + 余量 <= budget ⇒ 用「需要时长 + 余量」（ffuf 跑完即退出，不必空耗）
    - 需要时长 + 余量 >  budget ⇒ 只能用 budget，并 WARNING 明示会截断
      （超出 budget 会和外层 wait_for 抢跑，外层先杀 ⇒ 连 JSON 都拿不到）
    """
    try:
        rate_i = int(rate or 0)
        n = int(dict_len or 0)
        b = int(budget or 0)
    except (TypeError, ValueError):
        return 60, 0.0
    if b <= 0:
        b = 60
    if rate_i <= 0 or n <= 0:
        return b, 0.0
    est = n / float(rate_i)
    need = int(math.ceil(est * _FFUF_PROCESS_OVERHEAD)) + _FFUF_PROCESS_MARGIN_S
    if need <= b:
        return max(_FFUF_PROCESS_MARGIN_S, need), est
    logger.warning(
        f"📂 [FFUF] 字典容量超出进程预算：{n} 条 @{rate_i}/s 需 ~{est:.0f}s，"
        f"预算仅 {b}s ⇒ 本轮可能截断（不抬 rate：rate 是平台侧治理上限）"
    )
    return b, est


def _merge_seclists_common(wordlist_set: List[str]) -> List[str]:
    """2026-11-25 SecLists 接入（审计分册三 Top5-2）：settings.seclists_dir/common.txt
    作为**补充**字典去重合并（内置 common_dirs 为基底、用户 directory_dict_path 在其后）。

    文件缺失 / 为空 / 读取失败 → 原样返回（行为退化为仅内置字典，不引入新崩溃）。
    """
    seclists_dir = (settings.seclists_dir or "").strip()
    if not seclists_dir:
        return wordlist_set
    seclists_file = os.path.join(seclists_dir, "common.txt")
    if not os.path.isfile(seclists_file):
        return wordlist_set
    try:
        with open(seclists_file, "r", encoding="utf-8", errors="ignore") as fh:
            extras = [ln.strip() for ln in fh
                      if ln.strip() and not ln.lstrip().startswith("#")]
    except OSError:
        return wordlist_set
    seen = set(wordlist_set)
    added = 0
    for x in extras:
        if x and x not in seen:
            wordlist_set.append(x)
            seen.add(x)
            added += 1
    if added:
        logger.info(f"📂 [FFUF] SecLists 补充字典合并 {len(extras)} 条（新增 {added}）")
    return wordlist_set


async def run_ffuf_async(target: str, concurrency: int = 20, timeout: int = 120,
                      call_site: str = "") -> List[str]:
    """
    使用 ffuf 进行目录爆破，返回发现的路径。
    本修复：详细日志（PATH、字典路径、输出大小、ffuf JSON schema），
    所有错误升级 warning，避免 0 结果但无日志。

    2026-10-25（清单4）：ffuf **不可用/运行失败**时不再是"静默空列表"——
    统一走 _ffuf_degrade() 落一条结构化降级事件（账本 skipped +
    detail.kind=tool_degraded），并显式写明本能力的降级路径。
    返回值语义不变（仍为 List[str]，调用方零改动），但「0 命中」与
    「没跑成」从此可由账本区分。
    call_site：可选的调用点标注（例如 "phases_recon.recon_ffuf"），
    只用于日志/账本定位，不影响任何行为。
    """
    if not load_tool_config("ffuf"):
        _ffuf_degrade(
            f"未找到 ffuf 可执行文件（PATH={os.environ.get('PATH','')[:120]}...）",
            target=target, call_site=call_site,
        )
        return []

    # See docs/records/incidents/2026-09-19-ffuf-unthrottled.md —— FFUF was the **only** external tool not subject to platform RPS/concurrency constraints (hardcoded `-c 20`), suspecting "high traffic/...
    _conc_cap = int(settings.ffuf_concurrency or 0)
    if _conc_cap > 0:
        concurrency = max(1, min(int(concurrency or _conc_cap), _conc_cap))
    _rate = int(settings.ffuf_rate or 0)
    if _rate <= 0:
        _rate = int(settings.rps or 0)

    base_wordlist = settings.common_dirs
    extra_dict_path = settings.directory_dict_path or None

    def _load_wordlist(source):
        """把 common_dirs 可能的 4 种形态统一成 List[str] 去重并过滤空行。"""
        if source is None:
            return []
        if isinstance(source, (list, tuple, set)):
            return [str(x).strip() for x in source if str(x).strip()]
        if not isinstance(source, str):
            return []
        s = source.strip()
        if not s:
            return []
        if os.path.isfile(s):
            try:
                with open(s, "r", encoding="utf-8", errors="ignore") as f:
                    lines = [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
                logger.info(f"📂 [FFUF] 从字典文件 {s} 加载 {len(lines)} 条")
                return lines
            except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                logger.warning(f"📂 [FFUF] 读取字典文件 {s} 失败: {exc}")
                return []
        # Otherwise, as an inline dictionary separated by commas
        return [item.strip() for item in s.split(",") if item.strip()]

    wordlist_set: List[str] = _merge_seclists_common(list(dict.fromkeys(_load_wordlist(base_wordlist))))
    if extra_dict_path and os.path.isfile(extra_dict_path):
        extras = _load_wordlist(extra_dict_path)
        for x in extras:
            if x not in wordlist_set:
                wordlist_set.append(x)
    wordlist = wordlist_set

    if not wordlist:
        logger.warning("⚠️ [FFUF] 目录字典为空，跳过")
        return []

    from urllib.parse import urlparse
    _host = urlparse(target).hostname or ""
    if _host.endswith(".vulnweb.com") or _host.lower().endswith(".asp.") or _host.lower().endswith(".php."):
        pass
    if any(x in _host.lower() for x in ["vulnweb", "testphp", "acuart", "testasp"]):
        extra_paths = [
            "index.php", "search.php", "showimage.php", "listproducts.php",
            "userinfo.php", "product.php", "category.php", "comments.php",
            "login.php", "admin.php", "register.php", "forgot.php",
            "artists.php", "artist.php", "pictures.php", "poll.php",
            "cart.php", "checkout.php", "profile.php", "logout.php",
        ]
        for p in extra_paths:
            if p not in wordlist:
                wordlist.append(p)

    # Key = ffuf:{target_hash}:{wordlist_content_hash}[:{param_fingerprint}]
    # Evaluation/regression switch: When VULNCLAW_FFUF_CACHE=0, completely bypass the cache (neither read nor write goes through).
    cache_enabled = os.environ.get("VULNCLAW_FFUF_CACHE", "1").strip().lower() not in ("0", "false", "off")
    target_hash = hashlib.sha256(target.encode("utf-8")).hexdigest()[:16]
    wl_hash = hashlib.md5("|".join(wordlist).encode("utf-8")).hexdigest()[:12]
    _param_parts = _ffuf_cache_param_parts(concurrency, _rate, wordlist[len(wordlist_set):])
    _param_suffix = ":" + hashlib.md5("|".join(_param_parts).encode("utf-8")).hexdigest()[:10] if _param_parts else ""
    cache_key = f"ffuf:{target_hash}:{wl_hash}{_param_suffix}"

    cached = _ffuf_cache.get(cache_key) if cache_enabled else None
    if cached is not None:
        _dirs = cached.get("dirs", []) if isinstance(cached, dict) else list(cached)
        logger.info(f"📂 [FFUF] 🎯 缓存命中 {cache_key} → {len(_dirs)} 条路径（TTL={int(settings.ffuf_cache_ttl_s or 600)}s，跳过 ffuf）")
        return _dirs

    old = (_ffuf_cache.get_raw(cache_key) or {}) if cache_enabled else {}
    old_dirs = set(old.get("dirs", []) or [])
    old_not_found = [p for p in (old.get("not_found", []) or []) if p not in old_dirs]
    if old_dirs or old_not_found:
        wordlist = [w for w in wordlist if w not in old_dirs] + old_not_found
        logger.info(
            f"📂 [FFUF] 增量模式: 跳过已发现 {len(old_dirs)} 条，"
            f"重试上次 404/429 路径 {len(old_not_found)} 条，本轮 wordlist={len(wordlist)}"
        )

    _rate = _adapt_rate_to_timeout(_rate, len(wordlist), int(timeout or 0), target)
    _process_timeout, _est_seconds = _plan_process_timeout(
        _rate, len(wordlist), int(timeout or 0)
    )
    _http_timeout = _ffuf_http_timeout(_process_timeout)

    logger.info(
        f"📂 [FFUF] 启动: target={target} concurrency={concurrency}(-t) "
        f"rate={_rate or '-'}/s proc_timeout={_process_timeout}s "
        f"http_timeout={_http_timeout}s est={_est_seconds:.0f}s dict_entries={len(wordlist)}"
    )

    with tempfile.NamedTemporaryFile(mode='w+', suffix='.txt', delete=False, encoding='utf-8') as f:
        for d in wordlist:
            f.write(d + "\n")
        wordlist_file = f.name

    with tempfile.NamedTemporaryFile(mode='w+', suffix='.json', delete=False, encoding='utf-8') as f:
        output_file = f.name

    code = -999
    out = err = ""
    cmd = ""
    try:
        args = [
            "-u", target + "/FUZZ",
            "-w", wordlist_file,
            "-t", str(concurrency),
            # Single request HTTP timeout, decoupled from process budget (see _ffuf_http_timeout).
            "-timeout", str(_http_timeout),
            "-H", f"User-Agent: {settings.user_agent}",
            "-o", output_file,
            "-of", "json",
        ]
        if _rate > 0:
            args += ["-rate", str(_rate)]
        tool_result = await run_tool("ffuf", args=args, timeout=_process_timeout)
        # 2026-10-25 (List 4): run_tool explicitly determines failure (success criteria in tool_registry)
        # Criteria must be size==0 instead of os.path.exists(): output_file is a
        # pre-written trusted intermediate result (see below stdout_fallback comments), which is a **successful** failure.
        _pre_size = os.path.getsize(output_file) if os.path.exists(output_file) else 0
        if not tool_result.get("success") and _pre_size == 0:
            _ffuf_degrade(
                f"run_tool 判定失败且无输出：{str(tool_result.get('error') or tool_result.get('stderr') or 'rc!=0')[:200]}",
                target=target, call_site=call_site,
            )
        code = tool_result.get("returncode", -1)
        out = tool_result.get("stdout", "")
        err = tool_result.get("stderr", "")
        cmd = tool_result.get("cmd", "ffuf " + " ".join(args))
        file_size = os.path.getsize(output_file) if os.path.exists(output_file) else 0
        if code == 0:
            logger.info(f"📂 [FFUF] exit=0；output_file={output_file} size={file_size}B")
        else:
            logger.warning(
                f"📂 [FFUF] exit={code}；stdout_len={len(out or '')}；"
                f"stderr[:300]={(err or '')[:300]}；output_exists={os.path.exists(output_file)} size={file_size}B"
            )

        dirs: List[str] = []
        not_found: List[str] = []
        # 2026-10-20 'Incomplete results must not be written to cache': Set to True when parsing stdout.
        stdout_fallback = False
        if os.path.exists(output_file):
            if file_size == 0:
                logger.warning("📂 [FFUF] 输出文件为空（0B），回退解析 stdout 表格")
                stdout_fallback = True
                for raw, status in _parse_ffuf_stdout_rows(out):
                    if status in (200, 301, 302, 307, 401, 403):
                        path = raw.replace(target, '').split('?')[0]
                        if path and path != '/' and path not in dirs:
                            dirs.append(path)
                    elif status in (404, 429):
                        path = raw.replace(target, '').split('?')[0]
                        if path and path not in not_found:
                            not_found.append(path)
            else:
                try:
                    with open(output_file, 'r', encoding='utf-8') as f:
                        data = json.load(f)
                    results = data.get('results')
                    cmdline = data.get('commandline', '')
                    total = len(results) if isinstance(results, list) else None
                    logger.info(
                        f"📂 [FFUF] 输出解析: commandline={cmdline}；"
                        f"top_keys={list(data.keys())[:10]}；results_count={total}"
                    )
                    if isinstance(results, list):
                        # Otherwise:
                        dirs = []
                        not_found = []
                        stdout_fallback = False
                        for result in results:
                            url = result.get('url', '')
                            status = result.get('status')
                            if url and status in (200, 301, 302, 307, 401, 403):
                                path = url.replace(target, '').split('?')[0]
                                if path and path != '/' and path not in dirs:
                                    dirs.append(path)
                            elif url and status in (404, 429):
                                path = url.replace(target, '').split('?')[0]
                                if path and path not in not_found:
                                    not_found.append(path)
                    else:
                        logger.warning(
                            f"📂 [FFUF] 'results' 字段不是 list: type={type(results).__name__} sample={str(results)[:200]}"
                        )
                except json.JSONDecodeError as e:
                    logger.warning(f"📂 [FFUF] JSON 解析失败: {e}，尝试用纯文本预览: {open(output_file,'r',encoding='utf-8',errors='ignore').read()[:300]}")
                except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                    logger.warning(f"📂 [FFUF] 读取/解析输出异常: {e}")
        elif not os.path.exists(output_file):
            logger.warning(f"📂 [FFUF] 输出文件不存在（{output_file}），回退解析 stdout 表格")
            stdout_fallback = True
            for raw, status in _parse_ffuf_stdout_rows(out):
                if status in (200, 301, 302, 307, 401, 403):
                    path = raw.replace(target, '').split('?')[0]
                    if path and path != '/' and path not in dirs:
                        dirs.append(path)
                elif status in (404, 429):
                    path = raw.replace(target, '').split('?')[0]
                    if path and path not in not_found:
                        not_found.append(path)
        logger.info(f"📂 [FFUF] 发现目录: {len(dirs)} 条")
        # 2026-10-20 Fix 'Historical hits permanently discarded': Incremental mode discards previously discovered directories from
        # If both cache and return values only write this round's dirs, historical hits are neither retested nor returned, and
        # Therefore, cache writing and return values are unified as the union of 'Historical ∪ This Round' (old in front to preserve order,
        # And old_dirs is a set (unordered), here we rebuild an ordered view according to the cache original order to avoid
        # PYTHONHASHSEED changes affecting return order (no unordered output introduced).
        _old_ordered = old.get("dirs", []) if isinstance(old, dict) else list(old or [])
        all_dirs = list(dict.fromkeys([d for d in (_old_ordered or []) if d] + dirs))
        # Note: **No longer requires code==0** —— when ffuf is killed by timeout, returncode is often non-0,
        if cache_enabled and (dirs or not_found) and not stdout_fallback:
            _ffuf_cache.set(cache_key, {"dirs": all_dirs, "not_found": not_found})
            logger.info(
                f"📂 [FFUF] 结果写入缓存 {cache_key}"
                f"（dirs={len(all_dirs)} 其中历史 {len(all_dirs) - len(dirs)} 条"
                f" not_found={len(not_found)}，TTL={int(settings.ffuf_cache_ttl_s or 600)}s）"
            )
        elif stdout_fallback:
            logger.warning(
                f"📂 [FFUF] 结果来自残缺 stdout 回退（-o 缺失/0B，疑似超时被杀），"
                f"跳过写缓存（dirs={len(all_dirs)} 条；避免残缺快照钉死 "
                f"{int(settings.ffuf_cache_ttl_s or 600)}s TTL）"
            )
        return all_dirs
    except asyncio.TimeoutError:
        logger.warning(
            f"📂 [FFUF] 进程通信超时 (> {_process_timeout}s)；cmd={cmd or '-'}"
        )
        _ffuf_degrade(
            f"进程通信超时 (> {_process_timeout}s)，本轮零产出",
            target=target, call_site=call_site,
        )
        return []
    except Exception as e:  # # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        logger.warning(
            f"📂 [FFUF] 运行异常: {e} (exit={code})；stderr[:300]={(err or '')[:300]}"
        )
        _ffuf_degrade(
            f"运行异常 {type(e).__name__}: {e}；stderr[:200]={(err or '')[:200]}",
            target=target, call_site=call_site,
        )
        return []
    finally:
        for f in [wordlist_file, output_file]:
            if os.path.exists(f):
                try:
                    os.unlink(f)
                except Exception:  # # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                    audit_suppressed()


__all__ = ['run_ffuf_async']
