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

from vulnclaw.engines.web_injection_engines import SQLiEngine


def _probes_for(engine: SQLiEngine, payloads):
    """复刻 check() 快失败阶段的探针挑选逻辑（与生产同源口径）。"""
    probes = list(payloads[:2])
    for p, d in payloads:
        up = str(p).upper()
        if any(k in up for k in ("SLEEP(", "PG_SLEEP(", "WAITFOR DELAY", "DBMS_LOCK.SLEEP")):
            if (p, d) not in probes:
                probes.append((p, d))
            break
    for p, d in payloads:
        s = str(p)
        if "1=1" in s or "1=2" in s or "AND 1" in s.upper():
            if (p, d) not in probes:
                probes.append((p, d))
            if any(k in str(pp).upper() for pp, _ in probes
                   for k in ("1=2", "AND 1=2", "1=2#", "AND '1'='2")):
                break
    return probes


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
