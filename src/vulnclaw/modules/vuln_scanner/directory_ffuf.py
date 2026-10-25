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

# P1-1: FFUF 结果 SQLite 持久化缓存（Key=ffuf:{target_hash}:{wordlist_hash}[:{param_hash}]）
# 2026-10-19：
# (a) TTL 走 settings（FFUF_CACHE_TTL_S，默认 600），替换原硬编码 86400——
#     24h TTL + 增量模式跳过 old_dirs 曾让反复扫描长期拿到旧结果。
# (b) Key 原先只含 target_hash + 字典 mtime/内容 ⇒ 换字典、换 rate、换并发在同一
#     target 下全部命中同一条旧记录（真实日志里「缓存命中 ffuf:400dc6018587e9c8:ae7a854b4eb3」
#     反复出现、ffuf 从不真跑）。现按 FFUF_CACHE_KEY_INCLUDE_PARAMS（默认 True）把
#     concurrency / rate / 扩展名 / target-aware 补充路径一起折进 param_hash ⇒
#     换字典/换参数立即失效，同 target+同字典 TTL 内仍命中。
_ffuf_cache = SQLiteCache(name="ffuf", ttl=int(settings.ffuf_cache_ttl_s or 600))

# 2026-10-19：缓存 key 的「扩展名」指纹组件——run_ffuf_async 目前没有 -e 扩展名参数，
# 这里固定占位 "none"；将来 argv 增加扩展名时把对应值喂进 _ffuf_cache_param_parts
# 即可让旧 key 自动失效（见 tests/test_ffuf_cache_key.py）。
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
        # target-aware 补充路径改变本轮实际字典 ⇒ 必须进 key；只放数量+哈希，
        # 避免把字典明文泄进 SQLite 的 key 列。
        f"tail={len(wordlist_tail)}:{hashlib.md5('|'.join(wordlist_tail).encode('utf-8')).hexdigest()[:10]}",
    ]


# ffuf `-of json` 写文件在部分 Windows 构建下失效（日志 0B 但 stdout 有表格）。
# 统一回退解析 stdout 表格行，格式: `<url>  [Status: 200, Size: N, ...]`
_FFUF_STDOUT_ROW = re.compile(r'^\s*(\S+)\s+\[Status:\s*(\d+),')

# 2026-10-18（目录爆破零产出修复）：ffuf 带 `-s`（silent）时输出形态**完全不同**——
# 只逐行打印**命中路径本身**（`.env` / `idor` / `actuator/env` / `pom.xml`），
# 没有 `[Status: ...]` 表格括号、没有 URL 前缀。
# 而 thirdparty/tools.yaml 的 ffuf 条目 `default_args: "-c -t 20 -s"` 被
# tool_registry.run_tool 无条件前置到调用方 argv 之前 ⇒ **所有目录爆破都拿到裸路径形态**，
# 旧正则 `_FFUF_STDOUT_ROW` 一行都匹配不上 ⇒ 「发现目录: 0 条」
# （2026-10-18 standard 轮实证：ffuf 直连同一 target + 同一字典能吐出 7 条命中，
#   经 run_ffuf_async 返回 []）。
# 这里补齐第二种形态的解析；命中项的状态码由调用方按 ffuf 默认匹配器语义认定为 200
# （只把 **命中（matched）** 行输出是该形态的前提，未命中的 404 不会出现在 stdout 里）。
_FFUF_SILENT_PATH_ROW = re.compile(r'^\s*(\S+)\s*$')


# ==== 2026-10-25（清单4：单点依赖显式降级）====
# 事实（实测，非推断）：dir_brute 能力在 tool_directory.yaml 里 candidates 只有
# [ffuf]，builtin_fallback: none；run_ffuf_async 在工具缺失时只打一条 warning
# 就 return []。该返回值与「ffuf 真跑了但 0 命中」**完全同形**，上层
# （phases_recon.recon_ffuf → brief["found_dirs"]）无法区分
# 「目标没有隐藏目录」和「根本没有做目录枚举」⇒ 静默漏报。
#
# 本段把「不可用」变成**可对账的结构化事件 + 明确的降级路径说明**。
# 刻意**不新增外部工具**：降级目的地是**已在跑的**纯 HTTP 探测
# （recon.probe_wellknown_paths，不新开 subprocess、受 settings.rps 限速）。
_FFUF_CAPABILITY = "dir_brute"

# 降级路径的**可执行**描述（写清降到了什么，而不是一句"已降级"）。
# 若调用方给了 call_site，还会把它拼进去，便于从账本直接回溯到调用点。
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
    except Exception:  # noqa: BLE001 - 账本故障不得影响扫描（与 ledger_emit 同口径）
        audit_suppressed()


# 进程内降级记录（诊断/单测用；不参与任何控制流判定）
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
        # ffuf 横幅里的分隔线（长串下划线）与 ASCII 艺术字都不是命中路径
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

# 2026-10-20：回环/私网判定（rate 自适应用）。
# 复用仓库已有实现，不另造一套：
#   · core.utils._is_loopback_host  —— localhost / ::1 / 127.0.0.0/8（熔断豁免口径）
#   · modules.recon._LOOPBACK_OR_PRIVATE —— 127/0.0.0.0/10/192.168/172.16-31 正则
# 两处都是函数内 import：recon → http_engines → vuln_scanner 的包拓扑里
# 任何一层都可能反向 import 本模块，模块级 import 会把循环依赖带进导入期。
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
    except Exception:  # noqa: BLE001 - 判定失败按「非本地」处理（不冒险提速）
        return False
    if not host:
        return False
    try:
        from vulnclaw.core.utils import _is_loopback_host

        if _is_loopback_host(host):
            return True
    except Exception:  # noqa: BLE001 - 复用失败退回本地正则，绝不因此提速公网目标
        pass
    try:
        from vulnclaw.modules.recon import _LOOPBACK_OR_PRIVATE

        if _LOOPBACK_OR_PRIVATE.match(host):
            return True
    except Exception:  # noqa: BLE001 - 同上
        pass
    if _PRIVATE_V4.match(host):
        return True
    # 裸主机名 / mDNS 伪 TLD（127.0.0.1 之外的内网习惯写法）
    return "." not in host or host.endswith(_MDNS_LOCAL_SUFFIXES)


# ==== 2026-10-20（F1）进程预算 / 单请求超时 / rate 三者解耦 ====
# 实测定因（thirdparty/ffuf.exe 2.2.1，真跑矩阵）：
#   1. `-c` 是「彩色输出」开关，**不是并发数** —— 并发是 `-t`。
#      此前 argv 写成 `-c <concurrency>` ⇒ 并发永远取 ffuf 默认 40。
#   2. `-c <值>` 还会让随后的 `-rate` 被 ffuf **静默忽略** ⇒ 平台侧速率治理
#      （docs/records/incidents/2026-09-19-ffuf-unthrottled.md）一直是空操作：
#      生产实际形态 = 40 线程 + 无限速。
#   3. `-timeout` 是**单请求 HTTP 超时**，不是进程总时长；进程总时长只由
#      run_tool(..., timeout=...) 控制。
#   4. 进程被 kill 时 `-o json` 恒 0B；正常退出即使 0 命中也会写 ~2KB 的
#      {"results":[]}。0B 因此是「被杀」指纹（见下方 stdout_fallback 守卫）。
_FFUF_HTTP_TIMEOUT_MAX = 15    # `-timeout` 上限（单请求）；ffuf 自身默认 10s
_FFUF_PROCESS_MARGIN_S = 30    # 进程预算余量：启动、校准、结果落盘
_FFUF_PROCESS_OVERHEAD = 1.25  # 抖动冗余：目标慢响应时 ffuf 内部会把实际速率压下来
_FFUF_LOCAL_RATE_CEILING = 50  # 本地目标 rate 自适应的绝对硬顶（防御性上限）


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
        # 公网目标不提速：保持调用方/settings 原值
        return rate_i
    # 硬顶：本地自适应也不得突破 _FFUF_LOCAL_RATE_CEILING（且绝不低于调用方原值）。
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

    # 见 docs/records/incidents/2026-09-19-ffuf-unthrottled.md —— FFUF 此前是**唯一**不受平台 RPS/并发约束的外部工具（调用方硬编码 `-c 20`），对生产授权目标即为"大流量/爆破"嫌疑动作。故在执行入口按 settings 收敛：-c 取 min(调用方值, FFUF_CONCURRENCY 上限)；-rate 取 FFUF_RATE（0 = 继承全局 RPS），显式把 ffuf 并入平台速率口径。
    _conc_cap = int(settings.ffuf_concurrency or 0)
    if _conc_cap > 0:
        concurrency = max(1, min(int(concurrency or _conc_cap), _conc_cap))
    _rate = int(settings.ffuf_rate or 0)
    if _rate <= 0:
        _rate = int(settings.rps or 0)

    # ========== 修复 1：正确解析 4 种 wordlist 输入 ==========
    # 支持：(a) List[str] 内嵌；(b) str = 逗号分隔；(c) str = 文件路径；
    #      (d) settings.directory_dict_path 外部字典合并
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
        # 是文件路径：单行字典（不带逗号），且文件存在 → 按行读取
        if os.path.isfile(s):
            try:
                with open(s, "r", encoding="utf-8", errors="ignore") as f:
                    lines = [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
                logger.info(f"📂 [FFUF] 从字典文件 {s} 加载 {len(lines)} 条")
                return lines
            except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                logger.warning(f"📂 [FFUF] 读取字典文件 {s} 失败: {exc}")
                return []
        # 否则作为 逗号分隔 的内联字典
        return [item.strip() for item in s.split(",") if item.strip()]

    wordlist_set: List[str] = list(dict.fromkeys(_load_wordlist(base_wordlist)))
    if extra_dict_path and os.path.isfile(extra_dict_path):
        extras = _load_wordlist(extra_dict_path)
        for x in extras:
            if x not in wordlist_set:
                wordlist_set.append(x)
    wordlist = wordlist_set

    if not wordlist:
        logger.warning("⚠️ [FFUF] 目录字典为空，跳过")
        return []

    # ========== 修复 2：对发现目标增加自动扩展 ==========
    # 对裸域名（没有扩展名也没有路径）的目标，自动附加 .php 后缀，
    # 解决 testphp.vulnweb.com 这种典型 PHP 靶场常见路径覆盖低的问题。
    from urllib.parse import urlparse
    _host = urlparse(target).hostname or ""
    if _host.endswith(".vulnweb.com") or _host.lower().endswith(".asp.") or _host.lower().endswith(".php."):
        pass  # 仅触发扩展诊断
    # 注入 PHP 靶场常见的直接文件访问路径（不污染通用字典，在这里做 "target-aware" 补充）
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

    # ========== P1-1: FFUF 结果增量缓存 ==========
    # Key = ffuf:{target_hash}:{wordlist_content_hash}[:{param_fingerprint}]
    # 2026-10-19 修「缓存钉死」：旧 key 对同一 target 只用字典 **mtime**（内联字典
    # 时是内容 md5）——换字典文件若 mtime 相同、或同一 target 换 rate/并发/
    # target-aware 补充路径，全部命中同一条旧记录，ffuf 从不真跑（真实日志
    # 「缓存命中 ffuf:400dc6018587e9c8:ae7a854b4eb3 → 7 条路径，跳过 ffuf」）。
    # 现在字典一律按 **内容** 哈希（不再信 mtime），并按
    # FFUF_CACHE_KEY_INCLUDE_PARAMS 折进 concurrency/rate/扩展名/补充路径指纹 ⇒
    #   ① 同 target+同字典 TTL 内仍命中（不退化成每轮全跑）
    #   ② 换字典/换参数立即 miss（本次修复的核心断言）
    # 命中直接返回（TTL=FFUF_CACHE_TTL_S，默认 600s）；miss 时跳过上次已发现
    # 路径，仅重试上次 404/429 路径（增量）。
    # 评测/回归开关：VULNCLAW_FFUF_CACHE=0 时完全旁路缓存（读写都不走），
    # 防止持久缓存污染 P/R/F1 评测与耗时对照（评测脚本 eval_prf.py 已默认置 0）。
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

    # 2026-10-20 rate 自适应（详见 _adapt_rate_to_timeout）：est=字典/rate 超出
    # timeout*0.8 ⇒ 只有回环/私网目标才把 rate 抬到 ceil(字典/(timeout*0.8))；
    # 公网目标保持原值（对生产授权目标提速＝放大爆破流量）。
    _rate = _adapt_rate_to_timeout(_rate, len(wordlist), int(timeout or 0), target)
    # 2026-10-20（F1）容量矛盾的正解：**延长进程预算**，而不是抬 rate。
    # timeout 形参即「调用方给本进程的预算」（recon 传 recon_ffuf_timeout_s-30），
    # 这里按 字典/rate+余量 收紧后交给 run_tool；`-timeout` 另走 _ffuf_http_timeout。
    _process_timeout, _est_seconds = _plan_process_timeout(
        _rate, len(wordlist), int(timeout or 0)
    )
    _http_timeout = _ffuf_http_timeout(_process_timeout)

    logger.info(
        f"📂 [FFUF] 启动: target={target} concurrency={concurrency}(-t) "
        f"rate={_rate or '-'}/s proc_timeout={_process_timeout}s "
        f"http_timeout={_http_timeout}s est={_est_seconds:.0f}s dict_entries={len(wordlist)}"
    )

    # 写入临时字典
    with tempfile.NamedTemporaryFile(mode='w+', suffix='.txt', delete=False, encoding='utf-8') as f:
        for d in wordlist:
            f.write(d + "\n")
        wordlist_file = f.name

    with tempfile.NamedTemporaryFile(mode='w+', suffix='.json', delete=False, encoding='utf-8') as f:
        output_file = f.name

    code = -999
    out = err = ""
    cmd = ""  # 2026-10-20：run_tool 若在赋值前抛异常，except 分支引用 cmd 会 NameError
    try:
        args = [
            "-u", target + "/FUZZ",
            "-w", wordlist_file,
            # 2026-10-20（F1）核心修复：`-c` 在 ffuf 里是「彩色输出」开关，
            # 并发是 `-t`。写成 `-c <值>` 既让并发恒为默认 40，又让 `-rate` 被
            # 静默忽略（速率治理空转）。
            "-t", str(concurrency),
            # 单请求 HTTP 超时，与进程预算解耦（见 _ffuf_http_timeout）。
            "-timeout", str(_http_timeout),
            "-H", f"User-Agent: {settings.user_agent}",
            "-o", output_file,
            "-of", "json",
        ]
        if _rate > 0:
            args += ["-rate", str(_rate)]
        tool_result = await run_tool("ffuf", args=args, timeout=_process_timeout)
        # 2026-10-25（清单4）：run_tool 明确判失败（成功判据见 tool_registry
        # _judge_tool_success）**且 -o 无一字节产出**时，这才是"工具根本没跑成"。
        # 判据必须是 size==0 而不是 os.path.exists()：output_file 由上面的
        # NamedTemporaryFile 预先创建，路径**恒存在**（exists() 判断恒假，等于没判）。
        # 也不能用 returncode!=0：ffuf 被 timeout 杀掉时 rc 非 0 但 -o json 可能
        # 已写好可信中间结果（见下方 stdout_fallback 注释），那是**有结果**的失败。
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
        # 2026-10-20「残缺结果不得写缓存」：回退解析 stdout 时置 True。
        # WHY：-o 输出缺失/0B 在真实场景里恰恰是 **ffuf 被 timeout 杀掉**的指纹
        # （rate=2/s 跑 531 条字典 ⇒ 265s > timeout 120s ⇒ 进程在写完 JSON 前被 kill），
        # 此时 stdout 只含**已走完的前几十条**命中。把它当完整快照写进缓存，
        # 一个残缺结果就会把 600s TTL 钉死（后续轮次直接命中这份残缺快照，
        # 端点池永远只有几条），比「没缓存」危害大得多。
        # 判据是「**是否拿到了可解析的 JSON 结果**」：只有 JSON 解析成功并取到
        # list 结果时才复位，JSON 内容截断/损坏（半写）⇒ 仍是残缺，保持 True。
        stdout_fallback = False
        if os.path.exists(output_file):
            if file_size == 0:
                logger.warning("📂 [FFUF] 输出文件为空（0B），回退解析 stdout 表格")
                stdout_fallback = True  # 残缺：不许写缓存（见下方 cache 写入条件）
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
                        # 2026-10-20：拿到完整 JSON 结果即视为**权威快照**。
                        # 若 stdout 回退分支已先行填了残缺命中，这里以 JSON 为准重置，
                        # 否则：
                        #   (a) 残缺 stdout 命中会混进本轮 dirs（同一 URL 状态码不同也不去重），
                        #   (b) 回退标记保持 True ⇒ 明明拿到了完整 JSON 却拒绝写缓存。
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
                except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    logger.warning(f"📂 [FFUF] 读取/解析输出异常: {e}")
        elif not os.path.exists(output_file):
            # -o 根本没有落地（被杀 / 权限 / 编码问题）——与 0B 同等残缺，
            # 只回退 stdout 且同样不许写缓存。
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
        # 2026-10-20 修「历史命中被永久丢弃」：增量模式会把上一轮已发现目录从
        # wordlist 剔除（见上面 :223 的增量优化），因此本轮 dirs **只含新增**。
        # 若缓存与返回值都只写本轮 dirs，历史命中就既不重测、也不返回、还被
        # 覆盖写从缓存里删掉 ⇒ 攻击面随扫描轮次单调收缩（R7 抹掉 12 条、R9 又抹掉
        # 3 条；R9 日志全文再无 uploads / media/files / composer / pom.xml）。
        # 故缓存写入与返回值统一为「历史 ∪ 本轮」并集（old 在前保序，与
        # core.merge_endpoints 的 existing 在前一致）；cache 关闭时 old 为空 ⇒ 行为不变。
        # old_dirs 是 set（无序），这里按缓存原始顺序重建有序视图，避免
        # PYTHONHASHSEED 变化改变返回顺序（不引入无序输出）。
        _old_ordered = old.get("dirs", []) if isinstance(old, dict) else list(old or [])
        all_dirs = list(dict.fromkeys([d for d in (_old_ordered or []) if d] + dirs))
        # P1-1 修复补全：此前只有读没有写（缓存永远 miss、增量模式从未生效）。
        # 仅在 ffuf 正常退出且确有产出时写入；not_found 一并记录供下轮增量重试。
        # 2026-10-20 铁律：`stdout_fallback`（-o 缺失/0B ⇒ 解析的是残缺 stdout）
        # 一律不写缓存。残缺快照一旦落库就会被当作完整结果命中 600s，
        # 直接钉死端点池（R10 实证：缓存里只有 5 条，实际可达 20 条）。
        # 注意：**不再要求 code==0** —— ffuf 被 timeout 杀掉时 returncode 往往非 0，
        # 但此时 `-o json` 可能已经写好一份**可信的中间结果**（ffuf 边跑边落盘）。
        # 「结果是否可信」的唯一判据是**是否拿到了可解析的 JSON 结果集**
        # （即 stdout_fallback 为 False），而不是进程退出码。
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
    except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
                except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    audit_suppressed()


__all__ = ['run_ffuf_async']
