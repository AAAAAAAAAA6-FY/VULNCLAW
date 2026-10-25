# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""P3-1 冷启动耗时先验表（按层分层）—— 2026-10-25。

## 这份表是怎么来的（全部数字都有可重跑命令）

数据源：`_runtime_cache/metrics/tool_usage.jsonl`
（`core/tool_governance.py::record_result` 每次工具调用一行，字段
`ts/tool/capability/success/duration_ms/error`）。

重跑命令（仓库根）：

    python -c "import json,collections;rows=[json.loads(l) for l in open('_runtime_cache/metrics/tool_usage.jsonl',encoding='utf-8') if l.strip()];print(len(rows))"

删失处理：`error` 以 `Timeout` 开头的行是**右删失**样本（只知道「至少花了 T」），
不参与分位数的完全观测集，交给 `core/timeout_stats.py::censored_quantiles` 做
Tobit 估计；该函数判定 `low_confidence`（删失比 >= 40%）时本表回退到
`naive_p90_excl_censored`（只用未超时样本算 p90，并把 method 字段写清楚）。
—— 这与 `docs/design/SCHEDULER_FAULT_TOLERANCE_AND_PLATFORM_TIMEOUT.md` §5.3
第 1 条「超时是右删失，不能当耗时」是同一口径。

## ⚠️ target_class 分层：**数据不足，本表不提供**

P3-1 的原始目标是「按 `target_class` 分层」。实测（2026-10-25）：

| 检查项 | 实测结果 |
|---|---|
| `tool_usage.jsonl` 是否有目标侧字段（target/url/endpoint/host） | **无**（3033 行，字段只有 ts/tool/capability/success/duration_ms/error）|
| `ledger/task_events.jsonl` 是否有耗时字段 | **无**（顶层字段里没有任何 duration/elapsed/*_ms）|
| 唯一能 join target 的耗时源 `metrics/all.jsonl` | 48 个快照 / **10 个 distinct target** |
| 其中同一 target(`127.0.0.1:8090`) 的重复快照 | **35 次**（伪重复，不是独立样本）|

⇒ 按 `target_class` 分层时每档的**独立 target 数**：

| target_class | 独立 target | 快照数 | 够 n>=30 吗 |
|---|---|---|---|
| static_root（无参根路径） | 6 | 42（其中 35 是同一个 8090） | 不 |
| has_param（有 query 或有路径） | 1 | 1 | 不 |
| has_login（含 /login） | 3 | 5 | 不 |

**结论：target_class 分层的样本量是 1~6 个独立目标，远低于阈值 30，
本表不为它编造数值**（编出来的分层表会让「零样本第一天」用上假精度）。
`TARGET_CLASS_LAYER` 里保留实测计数与 `status="insufficient"`，
让下一个人一眼看到「为什么没有这一层」，而不是以为漏做了。

## 实际提供的分层：capability（工具行为类别）

这是设计文档 §5.2「表 A：按行为类别的冷启动先验」的同一口径，也是**唯一有足够样本**
的分层维度（14 档，其中 10 档 n>=30；样本跨 8 个日期，不是同一次扫描的重复）。

## 开关（默认关闭 = 不改基线）

`VULNCLAW_COLD_START_LAYERED`（环境变量）：
- 未设置 / `0` / `false` / `no` / `off` ⇒ `layered_enabled()` 为 False，
  `cold_start_prior()` 恒返回 `LEGACY_PRIOR`（= 分层表引入前的口径），**不读分层表**；
- `1` / `true` / `yes` / `on` ⇒ 返回分层档（带 `n` / `source` / `method`）。

刻意用环境变量而不是 `config/settings.py` 的新字段：本项写域只覆盖
`ai/v100/smart_queue.py` + 新建文件，**不动 settings**；而 settings 侧的
「幽灵引用 / 死配置」守卫（`tests/test_core_imports.py`）会拦下"声明了但没人读"的字段。
环境变量在开关关闭时对生产行为零影响，符合「避免改变基线」。

## 接线状态（如实说明）

本模块**目前没有生产调用点**：`smart_queue.py` 不做 timeout 决策
（timeout 走 `core/timeout_resolver.py`），而 `timeout_resolver.py` 不在本项写域内。
本项交付的是「可读、可断言、可被下一次改动接上」的数据层 + 开关，
不声称已经改变了任何一次真实扫描的超时行为。
"""

from __future__ import annotations

import os
from typing import Any, Dict, Optional

__all__ = [
    "TABLE_VERSION",
    "MIN_SAMPLES",
    "LAYERED_ENV",
    "CAPABILITY_LAYER",
    "TARGET_CLASS_LAYER",
    "LEGACY_PRIOR",
    "layered_enabled",
    "cold_start_prior",
    "insufficient_layers",
]

#: 表结构版本（改字段语义必须 +1）
TABLE_VERSION = 1

#: 少于这个样本数的档**不得**用于决策，只能沿用全局默认（与 timeout_stats.MIN_SAMPLES 同值）。
MIN_SAMPLES = 30

#: 分层开关的环境变量名（默认关闭）。
LAYERED_ENV = "VULNCLAW_COLD_START_LAYERED"

#: 关掉分层时的返回值 —— 语义是「没有分层表时的口径」。
#: 刻意与 `core/timeout_resolver.py::DEFAULT_TIMEOUT_S` 保持同值（120s），
#: 但这里**不 import** 它：数据模块 import 解析器会制造循环依赖风险，
#: 而两者都需要独立可测。守卫里断言这两个常量相等。
LEGACY_PRIOR: Dict[str, Any] = {
    "source": "legacy_global_default",
    "layered": False,
    "soft_s": 120.0,
    "hard_s": 600.0,
    "n": None,
}

#: 实测快照元信息（哪来的、多少行、什么时候测的）。
MEASUREMENT: Dict[str, Any] = {
    "measured_at": "2026-10-25",
    "source": "_runtime_cache/metrics/tool_usage.jsonl",
    "source_rows_at_measure": 3033,
    "distinct_dates": 8,
    "censoring_rule": "error.startswith('Timeout') => right-censored (excluded from observed set)",
    "quantile_target": 0.9,
    "hard_formula": "clamp(soft*1.5, 10, 600)",
}

#: 按 capability（工具行为类别）分层。
#:
#: 每档必带：n（样本数）/ source（数据来源）/ method（分位数口径）/ soft_s / hard_s。
#: `insufficient=True` 的档**不得**用于决策（n < MIN_SAMPLES），必须沿用 LEGACY_PRIOR。
CAPABILITY_LAYER: Dict[str, Dict[str, Any]] = {
    "template_scan": {
        "n": 589, "n_timeout": 284, "censored_ratio": 0.482,
        "tools": ["nuclei"], "source": "tool_usage.jsonl:capability=template_scan",
        "method": "naive_p90_excl_censored",
        "low_confidence": True,
        "low_confidence_reason": "删失比例 48.2% >= 40%：删失点只知道『至少 T』，"
                                 "对数正态外推不可靠（timeout_stats.HIGH_CENSOR_RATIO）",
        "soft_s": 35.9, "hard_s": 53.8, "insufficient": False,
    },
    "web_probe": {
        "n": 576, "n_timeout": 0, "censored_ratio": 0.0,
        "tools": ["curl", "nikto"], "source": "tool_usage.jsonl:capability=web_probe",
        "method": "tobit_p90", "low_confidence": False,
        "soft_s": 2.4, "hard_s": 10.0, "insufficient": False,
    },
    "port_scan": {
        "n": 466, "n_timeout": 0, "censored_ratio": 0.0,
        "tools": ["fscan", "nmap", "rustscan"], "source": "tool_usage.jsonl:capability=port_scan",
        "method": "tobit_p90", "low_confidence": False,
        "soft_s": 3.2, "hard_s": 10.0, "insufficient": False,
    },
    "endpoint_discovery": {
        "n": 424, "n_timeout": 0, "censored_ratio": 0.0,
        "tools": ["anew", "gau", "katana", "rad", "unfurl"],
        "source": "tool_usage.jsonl:capability=endpoint_discovery",
        "method": "tobit_p90", "low_confidence": False,
        "soft_s": 13.9, "hard_s": 20.9, "insufficient": False,
    },
    "fingerprint": {
        "n": 338, "n_timeout": 0, "censored_ratio": 0.0,
        "tools": ["EHole", "cdncheck"], "source": "tool_usage.jsonl:capability=fingerprint",
        "method": "tobit_p90", "low_confidence": False,
        "soft_s": 14.5, "hard_s": 21.8, "insufficient": False,
    },
    "liveness": {
        "n": 252, "n_timeout": 3, "censored_ratio": 0.012,
        "tools": ["httpx"], "source": "tool_usage.jsonl:capability=liveness",
        "method": "tobit_p90", "low_confidence": False,
        "soft_s": 28.8, "hard_s": 43.2, "insufficient": False,
    },
    "oob": {
        "n": 146, "n_timeout": 81, "censored_ratio": 0.555,
        "tools": ["interactsh-client"], "source": "tool_usage.jsonl:capability=oob",
        "method": "naive_p90_excl_censored",
        "low_confidence": True,
        "low_confidence_reason": "删失比例 55.5% >= 40%（本机 OOB 服务不可达，恒 8s 超时）",
        "soft_s": 7.9, "hard_s": 11.9, "insufficient": False,
    },
    "param_discovery": {
        "n": 71, "n_timeout": 1, "censored_ratio": 0.014,
        "tools": ["arjun"], "source": "tool_usage.jsonl:capability=param_discovery",
        "method": "tobit_p90", "low_confidence": False,
        "soft_s": 5.5, "hard_s": 10.0, "insufficient": False,
    },
    "dir_brute": {
        "n": 70, "n_timeout": 1, "censored_ratio": 0.014,
        "tools": ["ffuf"], "source": "tool_usage.jsonl:capability=dir_brute",
        "method": "tobit_p90", "low_confidence": False,
        "soft_s": 865.7, "hard_s": 600.0, "insufficient": False,
    },
    "host_forensics": {
        "n": 63, "n_timeout": 0, "censored_ratio": 0.0,
        "tools": ["wevtutil"], "source": "tool_usage.jsonl:capability=host_forensics",
        "method": "tobit_p90", "low_confidence": False,
        "soft_s": 0.9, "hard_s": 10.0, "insufficient": False,
    },
    "ctf_scan_wrapper": {
        "n": 19, "n_timeout": 0, "censored_ratio": 0.0,
        "tools": ["__ctf_scanner__"], "source": "tool_usage.jsonl:capability=ctf_scan_wrapper",
        "method": "tobit_p90", "low_confidence": False,
        "soft_s": 0.6, "hard_s": 10.0, "insufficient": True,
    },
    "local_fixture": {
        "n": 16, "n_timeout": 0, "censored_ratio": 0.0,
        "tools": ["__ctf_fixture__"], "source": "tool_usage.jsonl:capability=local_fixture",
        "method": "tobit_p90", "low_confidence": False,
        "soft_s": 1.1, "hard_s": 10.0, "insufficient": True,
    },
    "java_deser_payload": {
        "n": 2, "n_timeout": 0, "censored_ratio": 0.0,
        "tools": ["ysoserial"], "source": "tool_usage.jsonl:capability=java_deser_payload",
        "method": "naive_p90_excl_censored", "low_confidence": True,
        "low_confidence_reason": "n=2 连朴素分位数都没有意义，只为保持表结构完整而登记",
        "soft_s": 0.1, "hard_s": 10.0, "insufficient": True,
    },
    "web_scan": {
        "n": 1, "n_timeout": 0, "censored_ratio": 0.0,
        "tools": ["zap"], "source": "tool_usage.jsonl:capability=web_scan",
        "method": "naive_p90_excl_censored",
        "low_confidence": True, "low_confidence_reason": "n=1，不构成任何统计依据",
        "soft_s": 0.0, "hard_s": 10.0, "insufficient": True,
    },
}

#: 按 target_class 分层 —— **实测数据不足，不提供数值**。
#:
#: 保留这一段的目的：把「为什么没做」变成可断言的证据，而不是一句口头说明。
#: 每档的 n 是**独立 target 数**（不是快照数）；`snapshots` 是含伪重复的快照数。
TARGET_CLASS_LAYER: Dict[str, Dict[str, Any]] = {
    "_meta": {
        "status": "insufficient",
        "reason": "按 target_class 分层需要每档 >= %d 个独立目标；实测每档只有 1~6 个"
                  % MIN_SAMPLES,
        "source": "metrics/all.jsonl（唯一能 join target 的耗时源）",
        "independent_groups": 10,
        "snapshots": 48,
        "pseudo_replication": "同一个 target(127.0.0.1:8090) 出现 35 次快照",
    },
    "static_root": {
        "n": 6, "snapshots": 42,
        "source": "metrics/all.jsonl:target with empty path+query",
        "insufficient": True,
        "note": "42 个快照里 35 个是同一个目标 ⇒ 独立样本只有 6",
    },
    "has_param": {
        "n": 1, "snapshots": 1,
        "source": "metrics/all.jsonl:target with query or non-root path",
        "insufficient": True,
        "note": "只有 /download?file=announcement.txt 一个目标",
    },
    "has_login": {
        "n": 3, "snapshots": 5,
        "source": "metrics/all.jsonl:target path contains /login",
        "insufficient": True,
        "note": "18104/18105/18106 三个登录靶场",
    },
}


def layered_enabled() -> bool:
    """分层开关（默认关闭）。非法值一律当关闭 —— fail-closed 到旧行为。"""
    try:
        raw = os.environ.get(LAYERED_ENV, "")
    except Exception:  # noqa: BLE001 - 取环境变量失败不得炸调用方
        return False
    return str(raw).strip().lower() in ("1", "true", "yes", "on")


def cold_start_prior(capability: Optional[str] = None, *,
                     target_class: Optional[str] = None) -> Dict[str, Any]:
    """取某档的冷启动先验。

    开关关闭（默认）⇒ 恒返回 `LEGACY_PRIOR` 的副本，**不读表**（基线不变）。
    开关打开时：
      - 命中 capability 且样本足够 ⇒ 返回该档（带 n/source/method）；
      - 命中但 n < MIN_SAMPLES ⇒ 返回 LEGACY_PRIOR，并附 `insufficient_reason`；
      - 未命中 ⇒ 返回 LEGACY_PRIOR，并附 `unknown_layer=True`。
    `target_class` 目前恒走「数据不足 ⇒ 沿用全局默认」这一支（见 TARGET_CLASS_LAYER）。
    """
    out = dict(LEGACY_PRIOR)
    if not layered_enabled():
        return out
    try:
        if target_class:
            tc = TARGET_CLASS_LAYER.get(str(target_class))
            if not isinstance(tc, dict) or tc.get("insufficient"):
                out["insufficient_reason"] = (
                    "target_class 分层数据不足（每档独立目标 1~6 < %d），沿用全局默认"
                    % MIN_SAMPLES)
                return out
        key = str(capability or "")
        if not key:
            return out
        row = CAPABILITY_LAYER.get(key)
        if not isinstance(row, dict):
            out["unknown_layer"] = True
            return out
        n = int(row.get("n") or 0)
        if n < MIN_SAMPLES or row.get("insufficient"):
            out["insufficient_reason"] = (
                "capability=%s 样本不够（n=%d < %d），沿用全局默认" % (key, n, MIN_SAMPLES))
            return out
        return {
            "source": row.get("source", ""),
            "layered": True,
            "soft_s": row.get("soft_s"),
            "hard_s": row.get("hard_s"),
            "n": n,
            "method": row.get("method", ""),
            "low_confidence": bool(row.get("low_confidence")),
            "layer": "capability",
            "capability": key,
        }
    except Exception:  # noqa: BLE001 - 取先验失败不得影响调用方
        return dict(LEGACY_PRIOR)


def insufficient_layers() -> Dict[str, int]:
    """列出所有 n < MIN_SAMPLES 的档（含 target_class 层），供报表/守卫使用。"""
    out: Dict[str, int] = {}
    for k, v in CAPABILITY_LAYER.items():
        try:
            n = int(v.get("n") or 0)
        except Exception:  # noqa: BLE001
            n = 0
        if n < MIN_SAMPLES or v.get("insufficient"):
            out["capability:" + k] = n
    for k, v in TARGET_CLASS_LAYER.items():
        if k.startswith("_"):
            continue
        try:
            n = int(v.get("n") or 0)
        except Exception:  # noqa: BLE001
            n = 0
        if n < MIN_SAMPLES or v.get("insufficient"):
            out["target_class:" + k] = n
    return out
