# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""SQLi 快失败探针「布尔对必须成对入场」守卫（2026-11-05）。

根因（实测，reflect_sqli 靶机）
------------------------------
`check()` 的快失败阶段原本只从载荷表里挑**第一条**布尔类探针就 `break`：
载荷表里 `1=1`（真命题）排在 `1=2`（假命题）前面 ⇒ 探针里只有 `1=1`。
而布尔盲注的信号**全在假命题侧**：
  · `1=1` 与基线几乎同形（实测 diff≈0.06）⇒ 天然无信号；
  · `1=2` 才产生结构差异（实测 diff≈0.48）⇒ 唯一信号。
于是快失败阶段永远"探针均无差异" ⇒ `return None` ⇒ **全量检测永不执行**
⇒ 真布尔盲注零产出。删掉成对逻辑，本文件即红。

注：本修复**不放宽判定标准** —— 仍要求探针阶段出现真实响应差异才进全量；
后续 A/B 复核 / 无害对照 / 重放稳定 / 反射验证四道门判据一字未改
（实测最终产出的是 `布尔盲注疑似` 而不是硬报 High，正是判据在起作用）。
"""

from vulnclaw.engines.web_injection_engines import (
    SQLiEngine,
    select_fast_fail_probes,
    _FAST_FAIL_MAX_PROBES,
)


def _probes_for(engine: SQLiEngine, payloads, db_type: str = "All"):
    """直接调用生产实现 —— 不再复刻一份逻辑。

    2026-11-08（D1）：本文件原先自己复刻了一遍探针挑选算法，于是生产代码改了、
    复刻的那份没改，测试照样绿 —— 测试成了"第二份不生效的实现"。
    现在一律走 `select_fast_fail_probes()`，与 `check()` 同一口径。
    """
    return select_fast_fail_probes(payloads, db_type)

def test_boolean_probe_includes_false_proposition():
    """布尔对必须成对入场：真命题之外，**假命题**也必须在探针里。

    这是本守卫的核心：信号只在假命题侧，缺了它快失败必然误杀。
    """
    eng = SQLiEngine()
    payloads = eng._get_payloads_for_db("All", "id", eng.max_payloads)
    probes = _probes_for(eng, payloads)
    names = [str(p) for p, _ in probes]
    assert any("1=1" in n for n in names), f"真命题缺失: {names}"
    assert any("1=2" in n or "AND 1=2" in n.upper() or "AND '1'='2" in n.upper()
               for n in names), f"假命题缺失 ⇒ 快失败会误杀真布尔盲注: {names}"


def test_probe_list_stays_bounded():
    """成对入场不得把探针数量放大（快失败是"少发请求"的优化，不是全量）。"""
    eng = SQLiEngine()
    payloads = eng._get_payloads_for_db("All", "id", eng.max_payloads)
    probes = _probes_for(eng, payloads)
    assert len(probes) <= 6, f"探针数失控（{len(probes)}）⇒ 快失败失去意义"


def test_payload_table_keeps_boolean_pairs():
    """载荷表本身必须同时保留真/假命题（删掉任一条则布尔盲注不可判）。"""
    eng = SQLiEngine()
    names = [str(p) for p, _ in eng._get_payloads_for_db("All", "id", eng.max_payloads)]
    assert any("1=1" in n for n in names)
    assert any("1=2" in n for n in names)


def test_reverse_payload_pairs_true_and_false():
    """逆命题构造必须把真命题与假命题对调（A/B 复核的前提）。"""
    eng = SQLiEngine()
    assert eng._generate_reverse_payload("1=1") == "1=2"
    assert eng._generate_reverse_payload("1=2") == "1=1"
    assert eng._generate_reverse_payload("1 AND 1=1") == "1 AND 1=2"


# ============================================================
# 2026-11-08（D1）：探针集必须打到**目标真的会执行**的方言
# ============================================================
# 事故实测（hard_lab /time_blind，只认 sleep/benchmark）：
#   旧探针集恒为 [1 OR 1=1, 1 OR 1=2, 1;WAITFOR DELAY '0:0:5'--] ⇒ 0/4 命中
#   （0.47~0.51s）；把 `1 AND SLEEP(5)` 放进探针集后 2/2 命中（8.49s / 8.52s）。
# 下面几条钉住"方言相关"的选取行为，避免又被改回"随便挑一条时间形态"。


def _time_probe_payloads(probes):
    keys = ("SLEEP(", "PG_SLEEP(", "WAITFOR DELAY", "DBMS_LOCK.SLEEP")
    return [str(p) for p, _ in probes
            if any(k in str(p).upper() for k in keys)]


def test_mysql_dialect_time_probe_is_sleep():
    """已识别为 MySQL 时，第一条时间探针必须是 SLEEP —— 不是 MSSQL 的 WAITFOR。"""
    eng = SQLiEngine()
    payloads = eng._get_payloads_for_db("MySQL", "id", eng.max_payloads)
    probes = _probes_for(eng, payloads, "MySQL")
    times = _time_probe_payloads(probes)
    assert times, "MySQL 目标上一条时间探针都没有 ⇒ 时间盲注必然漏报"
    assert "SLEEP(" in times[0].upper(), f"首条时间探针不是 MySQL 方言: {times}"
    assert "WAITFOR" not in times[0].upper(), f"首条时间探针是 MSSQL 方言: {times}"


def test_mssql_dialect_time_probe_is_waitfor():
    """已识别为 SQL Server 时优先 WAITFOR；SLEEP 仍在（方言识别可能错，留兜底）。"""
    eng = SQLiEngine()
    payloads = eng._get_payloads_for_db("SQL Server", "id", eng.max_payloads)
    probes = _probes_for(eng, payloads, "SQL Server")
    times = _time_probe_payloads(probes)
    assert times
    assert "WAITFOR" in times[0].upper(), f"SQL Server 首条应是 WAITFOR: {times}"
    assert any("SLEEP(" in t.upper() for t in times), "方言兜底缺失 ⇒ 识别错就全哑"


def test_unknown_dialect_covers_both_families():
    """方言未知（All）时必须同时覆盖 SLEEP 与 WAITFOR 两族。"""
    eng = SQLiEngine()
    payloads = eng._get_payloads_for_db("All", "id", eng.max_payloads)
    times = _time_probe_payloads(_probes_for(eng, payloads))
    assert any("SLEEP(" in t.upper() for t in times), f"缺 SLEEP 方言: {times}"
    assert any("WAITFOR" in t.upper() for t in times), f"缺 WAITFOR 方言: {times}"


def test_control_sleep_zero_is_not_a_time_probe():
    """`SLEEP(0)` / `0:0:0` 是对照形态，不产生延时信号，占预算无收益。"""
    eng = SQLiEngine()
    payloads = eng._get_payloads_for_db("All", "id", eng.max_payloads)
    times = _time_probe_payloads(_probes_for(eng, payloads))
    for t in times:
        assert "SLEEP(0)" not in t.upper(), f"对照形态进了探针集: {t}"
        assert "0:0:0" not in t, f"对照形态进了探针集: {t}"


def test_and_boolean_pair_present():
    """OR 族之外必须补齐 AND 族 —— 拦 " or " 的 WAF 上 OR 族必 403。"""
    eng = SQLiEngine()
    payloads = eng._get_payloads_for_db("All", "id", eng.max_payloads)
    names = [str(p).upper() for p, _ in _probes_for(eng, payloads)]
    assert any("AND 1=1" in n for n in names), f"AND 真命题缺失: {names}"
    assert any("AND 1=2" in n for n in names), f"AND 假命题缺失: {names}"


def test_probe_cap_is_enforced():
    """封顶常量真被使用（否则快失败退化成一次全量扫描）。"""
    eng = SQLiEngine()
    payloads = eng._get_payloads_for_db("All", "id", eng.max_payloads)
    probes = _probes_for(eng, payloads)
    assert len(probes) <= _FAST_FAIL_MAX_PROBES
    assert _FAST_FAIL_MAX_PROBES <= 6


def test_probe_selection_has_no_io():
    """纯函数：不接 session、不 await —— 选取本身不得发请求。"""
    import inspect
    sig = inspect.signature(select_fast_fail_probes)
    assert "session" not in sig.parameters
    assert not inspect.iscoroutinefunction(select_fast_fail_probes)


def test_real_payload_table_yields_working_probe_for_time_blind_lab():
    """端到端语义复刻：/time_blind 只认 sleep/benchmark。

    这是 D1 的最小复现：探针集里必须存在一条 **MySQL 方言** 的延时载荷，
    否则该靶场一次延时都观察不到 ⇒ check() 落到 `return None`。
    """
    eng = SQLiEngine()
    payloads = eng._get_payloads_for_db("MySQL", "id", eng.max_payloads)
    probes = _probes_for(eng, payloads, "MySQL")
    hits = [p for p, _ in probes
            if any(k in str(p).upper() for k in ("SLEEP(", "BENCHMARK("))
            and "SLEEP(0)" not in str(p).upper()]
    assert hits, f"没有任何能触发 /time_blind 的探针: {[str(p) for p, _ in probes]}"


def test_double_quote_time_probe_survives_standard_payload_limit():
    """R16as（2026-12-20, natas-17 双引号闭合盲注 MISS 实证）：

    natas17 的闭合形态是双引号（`username=" OR SLEEP(5)#` 挂死 20.9s/21.5s 实测），
    而旧载荷表 `" AND SLEEP` 双引号族 0 变体 ⇒ 引擎识别 MySQL 后仍全表无差异。

    三条断言（缺一即回潮）：
    1. 载荷表**存在**双引号 OR 时间探针（能力缺口根判据）；
    2. 在 standard 档 payload_limit=10 的截断窗口内**存活**（位置约束：
       放在数值 SLEEP 对之后 = index 10 恰被 unique[:max_count] 切掉的实测教训）；
    3. standard(10) 截断集构造的快失败探针组**含**该探针（select_fast_fail_probes
       的 time_probes[:2] 才能选到它，MySQL 方言 SLEEP 排序优先于 WAITFOR）。
    """
    eng = SQLiEngine()
    full = eng._get_payloads_for_db("MySQL", "username", 10**6)
    dq_time = [(p, d) for p, d in full
               if str(p).startswith('"') and any(k in str(p).upper() for k in ("SLEEP", "PG_SLEEP", "WAITFOR"))]
    assert dq_time, "载荷表缺双引号时间探针（能力缺口回潮）"

    standard = eng._get_payloads_for_db("MySQL", "username", 10)
    assert any(str(p).startswith('" OR SLEEP') for p, _ in standard), \
        f"双引号时间探针没活过 standard 档截断（unique[:10]）: {[str(p) for p, _ in standard]}"

    probes = _probes_for(eng, standard, "MySQL")
    assert any(str(p).startswith('" OR SLEEP') for p, _ in probes), \
        f"快失败探针组没选到双引号时间探针: {[str(p) for p, _ in probes]}"
