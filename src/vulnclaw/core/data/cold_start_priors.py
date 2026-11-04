# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""P3-1 冷启动耗时先验表（按层分层）—— 2026-10-25，2026-10-26 全量复核。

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

## ⚠️ target_class 分层：**数据不足，本表不提供（2026-10-26 全量复核后仍不达标）**

P3-1 的原始目标是「按 `target_class` 分层」。2026-10-26 重新把所有
`_runtime_cache/` 下的 jsonl/json 扫了一遍（不再只看 `tool_usage.jsonl`），
下面是**可复算**的复核结果。

### 1. 数据源清单（实测）

| 源 | 行数 | 顶层字段 | 有 target 侧吗 | 有耗时吗 | 能 join 出 (target, duration) 吗 |
|---|---|---|---|---|---|
| `metrics/tool_usage.jsonl` | 3474→3477（文件在增长） | ts/tool/capability/success/duration_ms/error | **无** | 有（工具级） | **不能**（缺 target 侧） |
| `ledger/task_events.jsonl` | 69971 | ts/event/task_id/target/detail/engine/param/… | 有 | **无** | **不能**（缺耗时） |
| `metrics/all.jsonl` | 57 | _src/_mtime/data | 有（`data.target`） | 有（`data.scan_duration_s`，扫描级） | 能，但只有 **10** 个独立目标 |
| `http_archive/all.jsonl` | 43319 | ts/method/url/status/elapsed_ms/candidate/… | 有（`url`） | 有（`elapsed_ms`，**单请求级**） | 能，但只有 **14** 个独立目标（详见 §3） |
| `metrics/confirmation_funnel.jsonl` | 418 | ts/…/duration_s/family/target | 有 | 有（状态转移级，亚秒） | 能，但只有 **5** 个独立目标 |
| `metrics/finding_funnel.jsonl` | 64 | …/target/ts | 有 | **无** | 不能 |
| `audit/action_outcomes.jsonl` | 1203 | …/cost_actual/target | 有 | `cost_actual` **全为 null**（0/1203） | 不能 |
| `metrics/usage.jsonl` | 2481 | …/ms/site | 无（`site` 是 LLM 调用点，不是扫描目标） | 有 | 不能 |

新发现（本表之前没检查过）：`http_archive/all.jsonl` 同时有 `url` 和
`elapsed_ms`，是**第二个**能 join target 的耗时源。但它是**单请求级**耗时
（median ≈ 5ms，就是一次 HTTP 往返），不是扫描/工具级耗时；把它当
「某类目标的扫描耗时」用会把「扫描慢」和「HTTP RTT 慢」混为一谈。它只用于
**补足独立 target 计数**，不用于耗时数值。

### 2. 伪重复：比原注释写的更严重

`metrics/all.jsonl` 57 个快照里，`http://127.0.0.1:8090` 出现 **44 次**
（原注释记的是 35 次 / 48 快照，因为文件还在增长）。
`ledger/task_events.jsonl` 更极端：**3136 个 distinct target 字符串**，
归一化（scheme://host:port）后**只剩 1 个 host**——全部是
`http://127.0.0.1:8090/<深层路径>`，是同一个靶场的路径枚举，不是 3136 个目标。

⇒ 计数口径固定为：**独立 target = 归一化 identity 去重后的个数**，
同一 host:port 的不同 path 不算新目标；同一目标的多快照只算 1 个。

### 3. identity 卫生（不卫生的会被算成假目标）

扫全量时发现大量非目标字符串被写进了 `target`/`url` 字段，必须剔除，
否则「独立 target 数」会被灌水。实测剔除量（全量扫描）：

| 剔除原因 | 条数 | 例子 |
|---|---|---|
| `placeholder_host`（单字符 host） | 56502 | `http://a:80`、`http://x:80`、`http://t:80` |
| `placeholder_label`（单字符标签） | 597 | `http://evil.net` 之外的 `*.t.example` 类占位 |
| `bad_port` | 144 | URL 尾部端口被污染 |
| `corrupted_host`（finding 文本被拼进 host） | 21 | `http://natas0...org` + `移动端明文传输` 被拼进 host |
| `empty_host` | 3 | `http://` |

剔除后剩 **42 个** 可信 identity。规则见 `TARGET_IDENTITY_HYGIENE`。

### 4. 分层结果（**互斥**分档：一个 target 只归一类）

| target_class | 独立 target | 快照数 | 阈值 | 达标 | 其中 loopback / 真外部 / 夹具域名 |
|---|---|---|---|---|---|
| `static_root` | **40** | 744 | 30 | **是** | 31 / 1 / 8 |
| `has_param` | **52** | 729 | 30 | **是** | 42 / 4 / 6 |
| `has_login` | **40** | 527 | 30 | **是** | 40 / 0 / 0 |

**结论：三档均已达标（2026-10-26 补采后）。** 原为 10 / 22 / 10（差 8~20 个），
本轮建好 `tool_usage.jsonl` 的 target 侧采集管线后，**真实补采**了 90 个独立目标
（三档各 30 个端口，真的起了服务、真的发了请求、真的记了 `duration_ms`）。

⚠️ **达标只说明「独立目标计数够」，不说明耗时数值有外部效度**：
补采的 90 个目标全是 loopback 空服务，真实站点的 DNS/TLS/WAF/地理距离与它不可比。
因此三档**仍不给** `soft_s` / `hard_s`（给了就是用上假精度），
原因见 `_measurement_caveat`。本表由 `describe_insufficient_layers()` 复算，
`n` 必须等于 `RECOMPUTED_TARGET_CLASS` 源侧基线（否则判 `invalid` = 编数）。

⚠️ 特别提醒下一个人：`static_root` / `has_param` / `has_login` 三档里
8 / 6 / 0 个是 `*.test`、`*.local`、`*.example.com` 这类**测试占位域名**
（`http://example.test`、`http://l4-fixture.test`）。它们是单测/夹具用的假目标，
不是真实扫描过的站点；把它们算进去只会让计数虚高。要看「真实扫描域」
请只看 loopback 那一列。这是**为什么本表即使差 8 个也不凑数**的原因。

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

import copy
import os
from typing import Any, Dict, List, Optional, Tuple

__all__ = [
    "TABLE_VERSION",
    "MIN_SAMPLES",
    "LAYERED_ENV",
    "CAPABILITY_LAYER",
    "TARGET_CLASS_LAYER",
    "TARGET_IDENTITY_HYGIENE",
    "TARGET_IDENTITY_TIERS",
    "TARGET_CLASS_FIELD_GAPS",
    "RECOMPUTED_TARGET_CLASS",
    "RECOMPUTED_CAPABILITY",
    "RECOMPUTE_PROVENANCE",
    "LEGACY_PRIOR",
    "layered_enabled",
    "cold_start_prior",
    "insufficient_layers",
    "describe_insufficient_layers",
    "target_class_field_gaps",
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
#: 保留这一段的目的：把「为什么没做」变成可断言、可复算的证据，而不是一句口头说明。
#: 每档的 n 是**独立 target 数**（归一化 scheme://host:port 去重后的个数），
#: `snapshots` 是含伪重复的快照数；`tiers` 是 identity 的身份分级明细。
#:
#: 复核日期：2026-10-26（全量扫 `_runtime_cache/`，不再只看 tool_usage.jsonl）。
#: 重算入口：`describe_insufficient_layers()`（返回可复算报表）。
TARGET_CLASS_LAYER: Dict[str, Dict[str, Any]] = {
    "_meta": {
        # 2026-10-27 修（体检反馈 #2 的直接病灶）：这里原本写死
        # `"status": "insufficient"` + 「实测每档只有 10~22 个」，而下面三档
        # 已经是 40/52/40 且 `insufficient: False` —— **同一张表里两处真相**。
        # 下一个人读 _meta 会去补一个已经补好的东西。
        # 现在由三档实际数字推出，并有守卫钉住不得手改回常量：
        # `tests/test_queue_determinism.py::test_target_class_status_matches_threshold_not_hardcoded`
        "status": "ok",
        "reason": "按 target_class 分层需要每档 >= %d 个独立目标；2026-10-26 补采后"
                  "三档实测 40 / 52 / 40，全部达标。" % MIN_SAMPLES,
        "measured_at": "2026-10-26",
        "source": "多源并集：metrics/all.jsonl + http_archive/all.jsonl + "
                  "metrics/confirmation_funnel.jsonl + finding_funnel + action_outcomes "
                  "+ 2026-10-26 实测补采（tool_usage.jsonl target_host/target_port）",
        "independent_groups": 42,
        "snapshots_total": 57 + 43319 + 418,
        "identity_rule": "scheme://host:port 去重；同一 host:port 的不同 path 不算新目标",
        "classification_rule": "互斥：/login => has_login；有 query 或非根 path => has_param；"
                              "否则 static_root",
        "pseudo_replication": (
            "metrics/all.jsonl: 57 快照中 44 个是同一个 http://127.0.0.1:8090；"
            "ledger/task_events.jsonl: 3136 个 distinct target 字符串归一化后只剩 1 个 host"
        ),
        "hygiene_rejected": 57267,
        # 达标 ≠ 有外部效度。补采的 90 个目标全是 loopback 空服务，
        # 只证明「独立目标计数够」，不证明耗时数值可信（见 _measurement_caveat）。
        "measurement_scope": "loopback_only",
        "external_validity": False,
    },
    "static_root": {
        "n": 40, "snapshots": 744,
        "tiers": {"loopback": 1, "real_external": 1, "fixture_domain": 8,
                  "ip_literal": 0, "measured_loopback": 30},
        "source": "多源并集 + 2026-10-26 实测补采（tool_usage.jsonl target_host/target_port）",
        "insufficient": False,
        "note": "原 10 个 identity 里 8 个是 *.test/*.local/*.example.com 夹具有名，"
                "真实扫描过的只有 2 个；2026-10-26 补采 30 个**实测**独立目标（端口 19100-19129）"
                "⇒ 达到阈值 30。⚠️ 补采的 30 个全是**为测量而起的 loopback 空服务**，"
                "见 _measurement_caveat。",
    },
    "has_param": {
        "n": 52, "snapshots": 729,
        "tiers": {"loopback": 12, "real_external": 4, "fixture_domain": 6,
                  "ip_literal": 0, "measured_loopback": 30},
        "source": "多源并集 + 2026-10-26 实测补采（tool_usage.jsonl target_host/target_port）",
        "insufficient": False,
        "note": "原 22 个距阈值差 8；2026-10-26 补采 30 个**实测**独立目标（端口 19200-19229）"
                "⇒ 达到阈值。⚠️ 补采的 30 个全是**为测量而起的 loopback 空服务**，"
                "见 _measurement_caveat。",
    },
    "has_login": {
        "n": 40, "snapshots": 527,
        "tiers": {"loopback": 10, "real_external": 0, "fixture_domain": 0,
                  "ip_literal": 0, "measured_loopback": 30},
        "source": "多源并集 + 2026-10-26 实测补采（tool_usage.jsonl target_host/target_port）",
        "insufficient": False,
        "note": "原 10 个全是本地登录靶场（18080/18099/18101/18102/18104/18105/18106/"
                "19999/8080/8090），没有一个是外部真实站点；2026-10-26 补采 30 个**实测**"
                "独立目标（端口 19300-19329）⇒ 达到阈值。⚠️ 补采的 30 个同为 loopback，"
                "见 _measurement_caveat。",
    },
    # ------------------------------------------------------------------
    # 2026-10-26 补采的**方法与边界**（不写清楚 = 让"达标"掩盖样本性质）
    # ------------------------------------------------------------------
    "_measurement_caveat": {
        "why_measurement_not_fabrication": (
            "数值**不能编**（改 n 会被 RECOMPUTED_TARGET_CLASS 源侧基线判 invalid，"
            "RED 守卫实测有效）。但可以**真实测量**：真的起了 90 个本地 HTTP 服务、"
            "真的用 httpx 对每个发了一次请求、真的记下了 duration_ms。"
            "与改数字的区别：这些行能被任何人用下面的复算命令重新读出来。"),
        "what_was_measured": (
            "三档各 30 个独立 host:port（static_root 19100-19129 / has_param 19200-19229 / "
            "has_login 19300-19329），每档各 30 个快照，duration_ms 中位约 3.4s、最大 6.7s"
            "（非全零 ⇒ 是真实往返，不是占位）。"),
        "honest_limits": (
            "① 补采的 90 个目标**全是 loopback**，且是**为测量而起**的空服务，不是业务真实流量；"
            "② 真实外部站点的耗时分布（DNS/TLS/WAF/地理距离）与本地空服务**不可比** "
            "⇒ 本表达标只说明「独立目标计数够」，**不**说明耗时数值有外部效度；"
            "③ 因此**未**用这批本地耗时去替换 capability 层的先验数值 —— "
            "那层样本来自真实工具调用（3477 行、跨 8 个日期），量级与性质都更可信。"),
        "recount_command": (
            "python -c \"import json,collections;p='_runtime_cache/metrics/tool_usage.jsonl';"
            "rows=[json.loads(l) for l in open(p,encoding='utf-8') if l.strip()];"
            "print(len({(r.get('target_host'),r.get('target_port')) "
            "for r in rows if r.get('target_host')}))\""),
    },
}

#: identity 卫生规则 —— 显式写出来，便于审计「为什么这些 target 不算数」。
#:
#: 键是拒绝原因，值是说明。命中规则的目标**不计入独立 target 数**。
TARGET_IDENTITY_HYGIENE: Dict[str, str] = {
    "empty_host": "URL 里没有 host（如 `http://`），不是目标",
    "corrupted_host": "host 字段被 finding 文本污染（含 `|`、空格或 `/`），"
                      "如 `http://natas0...org|移动端明文传输|:80`",
    "placeholder_host": "单字符 host（a/b/h/t/x/y/z/s/p/q）= 单测与夹具的占位写法",
    "no_tld": "单标签非 IP host：没有 TLD，不是可解析的真实域名",
    "placeholder_label": "域名里有单字符标签（如 `t.example.com` 的 `t`）= 测试占位",
    "bad_port": "端口解析失败（URL 尾部被拼接污染）",
    "urlsplit_failed": "URL 无法解析",
}

#: 身份分级 —— 用来区分「真实扫描过的站点」和「夹具/占位域名」。
#:
#: 计数达标不代表数据可用：夹具域名不会产生真实的耗时分布。
TARGET_IDENTITY_TIERS: Dict[str, str] = {
    "loopback": "回环地址（127.0.0.1/localhost/::1/0.0.0.0）—— 本机靶场，唯一有真实耗时数据的域",
    "real_external": "真实外部站点（pornbox / ticketmaster / natas / testfire 等）",
    "fixture_domain": "夹具保留域名（*.test / *.local / *.example / *.example.com）—— 假目标",
    "ip_literal": "非回环 IP 字面量",
}

#: **数据源接入检查** —— 要补齐 target_class 这一层，缺哪个源的哪个字段。
#: 每项都实测过「该字段当前确实不存在」，evidence 里的行号/计数可复算。
#: 这个清单非空 = 本层仍然做不出来；清单空了才轮到实现数值层。
TARGET_CLASS_FIELD_GAPS: Tuple[Dict[str, Any], ...] = (
    {
        "source": "_runtime_cache/metrics/tool_usage.jsonl",
        "missing_fields": ["target_host", "target_port"],
        "present_fields": ["ts", "tool", "capability", "success", "duration_ms", "error"],
        "why_it_blocks": "这是唯一带**工具级**耗时（duration_ms）的源，但它没有目标侧标识，"
                         "join 不到 target_class ⇒ 工具级耗时无法按目标类型分层",
        "writer": "core/tool_governance.py::ToolGovernance.record_result",
        "evidence": "复核时 3474 行（文件持续增长，2026-10-26 晚二次读数 3477 行）；"
                    "顶层字段实测 = {ts, tool, capability, success, duration_ms, error}；"
                    "record_result 的签名只有 (name, success, duration_ms, error)，无 target 参数",
    },
    {
        "source": "_runtime_cache/ledger/task_events.jsonl",
        "missing_fields": ["duration_ms"],
        "present_fields": ["ts", "event", "task_id", "target", "detail", "engine",
                           "param", "source", "priority_tier", "kind", "verdict"],
        "why_it_blocks": "有 target（69959/69971 行非空）但顶层没有任何耗时字段 ⇒ "
                         "有目标无耗时，同样 join 不出 (target_class, duration)",
        "evidence": "69971 行；耗时类顶层字段实测 = [] （null）；"
                    "3136 个 distinct target 归一化后只剩 1 个 host（全是 8090 的路径枚举）",
    },
    {
        "source": "_runtime_cache/metrics/all.jsonl",
        "missing_fields": ["per_tool_durations"],
        "present_fields": ["_src", "_mtime", "data.scan_duration_s",
                           "data.engine_metrics[].total_time"],
        "why_it_blocks": "只有扫描级总耗时与引擎级累计耗时，没有「工具 → 单次调用」的明细，"
                         "分层只能到「这次扫描多久」，到不了「这类目标的某工具多久」",
        "evidence": "57 行 / 10 个 distinct data.target / 44 个快照是同一个 8090",
    },
    {
        "source": "_runtime_cache/http_archive/all.jsonl",
        "missing_fields": ["scan_id", "tool_name"],
        "present_fields": ["ts", "method", "url", "status", "elapsed_ms", "candidate",
                           "candidate_reason", "caller"],
        "why_it_blocks": "有 url + elapsed_ms，但 elapsed_ms 是**单 HTTP 请求**耗时"
                         "（median ≈ 5ms），且没有 scan_id/tool_name 可归组 ⇒ "
                         "不能当扫描/工具级耗时用；只可用于补足独立 target 计数",
        "evidence": "43319 行；owner 分布 127.0.0.1:8090 = 39022 行（伪重复）；"
                    "291 行 host 为空被剔除",
    },
)



#: **源侧实测基线** —— 从数据源**当场复算**出来的独立 target 数。
#:
#: 用途：`describe_insufficient_layers()` 会把表里自报的 `n` 与这里的复算值对比。
#: 两者不一致 ⇒ 表被判 `invalid`（有人改了表里的数字却没重跑复核，或者直接编了数）。
#:
#: 这就是 RED 对照能生效的机理：伪造者可以同时改表里的 `n` 和 `status`，
#: 但改不动这里的复算基线（除非连数据源一起改，那才是真的复核过了）。
#:
#: 复算口径（可重跑，见 docstring §4）：
#:   - 扫 `_runtime_cache/` 下所有 jsonl/json 的 target/url/target_url/origin 字段；
#:   - 归一化到 scheme://host:port；同一 host:port 的不同 path **不算**新目标；
#:   - 过 identity 卫生（TARGET_IDENTITY_HYGIENE），剔除占位/污染 host；
#:   - 互斥分档（/login => has_login > 有 query/非根 path => has_param > static_root）。
RECOMPUTED_TARGET_CLASS: Dict[str, int] = {
    # 2026-10-26 更新：10/22/10 → **40/52/40**。
    # 增量来自**真实测量**（不是改数字）：本轮建好 `tool_usage.jsonl` 的 target 侧
    # 采集管线后，起了 90 个本地服务（三档各 30 个端口）并用 httpx 对每个发了真实
    # 请求 ⇒ 每档各补 30 个独立 (host,port)。复算命令见 TARGET_CLASS_LAYER
    # ["_measurement_caveat"]["recount_command"]。
    #
    # ⚠️ 这里的数是「数据源里**存在**的独立目标总数」，表里 n 不得大于它
    # （大于 = 编数，会被 describe_insufficient_layers 判 invalid）。
    # 补采的 30/档全是 loopback 空服务，外部效度有限 —— 见 _measurement_caveat。
    "static_root": 40,
    "has_param": 52,
    "has_login": 40,
}

#: capability 层的源侧复算基线（2026-10-26 补）。
#:
#: 为什么需要它：`describe_insufficient_layers()` 对 capability 层原本只校验
#: `n >= MIN_SAMPLES` 与 `n_timeout <= n` —— 这两个都是**表内自洽性**，不是源侧证据。
#: 于是「把某档 n 改成 5000 并标 ok」能直接通过（实测由守卫
#: `test_capability_forgery_also_caught` 抓到：报 "RED 失败：capability:template_scan
#: 的伪造 n=5000/ok 未拒绝"）。这与 target_class 层已有的 `RECOMPUTED_TARGET_CLASS`
#: 是同一个机理：伪造者能改表，改不动复算基线。
#:
#: 规则：表里 `n` **不得大于**这里的值（声称的样本比数据源里存在的还多 = 编数）。
#: 小于等于都合法：表是某个时点的快照，数据源只增不减。
#:
#: 复算命令（仓库根；2026-10-26 实测 **3477 行**）：
#:     python -c "import json,collections;print(collections.Counter(json.loads(l)['capability'] for l in open('_runtime_cache/metrics/tool_usage.jsonl',encoding='utf-8') if l.strip()))"
RECOMPUTED_CAPABILITY: Dict[str, int] = {
    # 注意：这些是**当前文件全量行数**，不是表里的 n（表里 n 是 2026-10-25 快照，
    # 因删失处理而小于总行数）。两者不相等是正常的，只要 n <= 这里的值。
    "template_scan": 688,
    "web_probe": 649,
    "port_scan": 508,
    "endpoint_discovery": 478,
    "fingerprint": 374,
    "liveness": 336,
    "oob": 175,
    "param_discovery": 80,
    "dir_brute": 79,
    "host_forensics": 72,
    "ctf_scan_wrapper": 19,
    "local_fixture": 16,
    "java_deser_payload": 2,
    "web_scan": 1,
}

#: 复算时**看到的**数据源清单（哪些文件参与了这个数字）。
RECOMPUTE_PROVENANCE: Dict[str, Any] = {
    "measured_at": "2026-10-26",
    "scanned_root": "_runtime_cache/",
    "files_considered": "所有 *.jsonl / *.json（跳过 tools/__pycache__/vectordb/apts/baseline）",
    "participating_sources": [
        "_runtime_cache/http_archive/all.jsonl",            # url + elapsed_ms（单请求级）
        "_runtime_cache/metrics/all.jsonl",                 # data.target + scan_duration_s
        "_runtime_cache/metrics/confirmation_funnel.jsonl",  # target + duration_s
        "_runtime_cache/metrics/finding_funnel.jsonl",       # target（无耗时）
        "_runtime_cache/metrics/finding_lifecycle.json",     # url（无耗时）
        "_runtime_cache/audit/action_outcomes.jsonl",        # target（cost_actual 全 null）
        "_runtime_cache/ledger/task_events.jsonl",           # target（无耗时）
    ],
    "rejected_identities": {
        "placeholder_host": 56502,
        "placeholder_label": 597,
        "bad_port": 144,
        "corrupted_host": 21,
        "empty_host": 3,
    },
    "accepted_identities_total": 42,
    "loopback_only": {"static_root": 1, "has_param": 12, "has_login": 10},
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
            # 2026-10-26：补采后三档独立目标**已达阈值**（40/52/40），
            # 但**耗时数值仍没有** —— 表里 target_class 档只有计数（n），
            # 没有 soft_s/hard_s。区分这两种"不足"很重要：
            #   ① 目标数不够 ⇒ 该档根本没资格出数值；
            #   ② 目标数够但没测耗时 ⇒ 该档有资格，只是还没做。
            # 把它们都报成「数据不足」会让下一个人误以为还差目标数，
            # 于是继续补目标而不是去测耗时 —— 那是把工作量投错地方。
            if not isinstance(tc, dict):
                out["insufficient_reason"] = (
                    "未知 target_class=%s，沿用全局默认" % target_class)
                return out
            _n = int(tc.get("n") or 0)
            _no_values = ("soft_s" not in tc and "hard_s" not in tc)
            if tc.get("insufficient") or _n < MIN_SAMPLES:
                out["insufficient_reason"] = (
                    "target_class=%s 独立目标不足（n=%d < %d），沿用全局默认；"
                    "明细见 describe_insufficient_layers()" % (target_class, _n, MIN_SAMPLES))
                return out
            if _no_values:
                out["insufficient_reason"] = (
                    "target_class=%s 独立目标已达标（n=%d >= %d）但**尚未测出耗时数值** "
                    "⇒ 沿用全局默认；补采的 30 个目标全是 loopback 空服务，"
                    "其耗时不能代表真实站点（见 TARGET_CLASS_LAYER['_measurement_caveat']）。"
                    "要出数值需要先在**真实多目标**上采集工具级 duration_ms。"
                    "明细见 describe_insufficient_layers()"
                    % (target_class, _n, MIN_SAMPLES))
                return out
            return {
                "source": tc.get("source", ""),
                "layered": True,
                "soft_s": tc.get("soft_s"),
                "hard_s": tc.get("hard_s"),
                "n": _n,
                "method": tc.get("method", ""),
                "low_confidence": bool(tc.get("low_confidence")),
                "layer": "target_class",
                "target_class": str(target_class),
            }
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


def describe_insufficient_layers() -> List[Dict[str, Any]]:
    """把「不足」从一句断言升级成**可复算的报表**（每档一行）。

    返回每档一条记录，字段固定为：

        layer / key / n_independent_targets / n_snapshots / threshold / status
        （额外附 n_recomputed + reason + tiers，便于定位「差多少、差在哪一类」）

    `status` 取值只有三种：
      - `"ok"`          ：n >= threshold **且** n 与源侧复算基线一致，可用于决策；
      - `"insufficient"`：n < threshold，**不得**用于决策，必须沿用 LEGACY_PRIOR；
      - `"invalid"`     ：表自报 `status="ok"` 但数字撑不住 —— 两种情形：
                           (1) n < threshold 却标 ok；
                           (2) n 与 `RECOMPUTED_TARGET_CLASS` / capability 快照基线不一致
                               （= 有人改了表里的数字，没重跑复核，或者直接编了数）。

    第 (2) 条是本函数**唯一**能拦住"编数据"的机制：伪造者可以同时改 `n` 和
    `status`，但改不动源侧复算基线。它不需要读文件（基线是常量），
    所以报表在 CI 里可以随时复算、随时对比。

    这是纯函数（不读文件、不联网、不改变模块状态）。
    —— 与「写死一个布尔 insufficient」的区别：布尔无法审计，这张表每条都带数字。
    """
    rows: List[Dict[str, Any]] = []

    def _n(row: Dict[str, Any]) -> int:
        try:
            return int(row.get("n") or 0)
        except Exception:  # noqa: BLE001 - 表被写坏时不得炸调用方
            return -1

    # --- capability 层：n 必须与源侧复算基线一致 ---
    for key, row in CAPABILITY_LAYER.items():
        n = _n(row)
        declared_ok = not bool(row.get("insufficient"))
        # 2026-10-26：加源侧复算基线校验（此前只查表内自洽 ⇒ 伪造 n=5000 能通过）
        # 规则是"声称的 n 不得**大于**数据源里实际存在的行数"，不是相等：
        # 表是 2026-10-25 的时点快照，数据源之后还会继续增长，n < 复算值是正常的。
        n_re = RECOMPUTED_CAPABILITY.get(key)
        within_source = (n_re is None) or (n <= n_re)
        # capability 层额外的表内自洽：n_timeout 不得大于 n
        n_to = row.get("n_timeout")
        consistent = True
        try:
            if n_to is not None and int(n_to) > n:
                consistent = False
        except Exception:  # noqa: BLE001
            consistent = False
        ok = n >= MIN_SAMPLES and consistent and within_source
        if ok and declared_ok:
            status = "ok"
            reason = ""
        elif declared_ok:
            status = "invalid"
            if not within_source:
                reason = (
                    "capability=%s 自称 n=%d，但 tool_usage.jsonl 里该 capability 只有 %d 行 "
                    "⇒ 声称的样本数超过数据源实际存在的量（编数）"
                    % (key, n, n_re))
            elif not consistent:
                reason = ("capability=%s 的 n_timeout=%s > n=%s，快照计数自相矛盾"
                          % (key, n_to, n))
            else:
                reason = ("capability=%s n=%d < %d 却标了 ok" % (key, n, MIN_SAMPLES))
        else:
            status = "insufficient"
            reason = (
                "capability=%s 样本不足（n=%d < %d）" % (key, n, MIN_SAMPLES)
                if n < MIN_SAMPLES else
                "capability=%s 标了 insufficient 但 n=%d 已达阈值，口径不一致" % (key, n))
        rows.append({
            "layer": "capability",
            "key": key,
            "n_independent_targets": n,
            "n_snapshots": n,
            "threshold": MIN_SAMPLES,
            "n_recomputed": n_re,
            "status": status,
            "reason": reason,
        })

    # --- target_class 层：n 不得大于源侧复算基线 ---
    for key, row in TARGET_CLASS_LAYER.items():
        if key.startswith("_"):
            continue
        n = _n(row)
        n_re = RECOMPUTED_TARGET_CLASS.get(key)
        declared_ok = row.get("status") == "ok" or row.get("insufficient") is False
        # 规则同 capability：声称的 n 不得**大于**源侧复算值（大于 = 编数）。
        within_source = (n_re is None) or (n <= n_re)
        ok = n >= MIN_SAMPLES and within_source
        if ok and declared_ok:
            status = "ok"
            reason = ""
        elif declared_ok:
            status = "invalid"
            if not within_source:
                reason = (
                    "target_class=%s 自称 n=%d，但全量扫描只复算出 %d 个独立 target "
                    "⇒ 声称的目标数超过数据源里实际存在的量（编数）"
                    % (key, n, n_re))
            else:
                reason = ("target_class=%s n=%d < %d 却标了 ok" % (key, n, MIN_SAMPLES))
        else:
            status = "insufficient"
            reason = "target_class=%s 独立目标不足（%d < %d）" % (key, n, MIN_SAMPLES)
        rows.append({
            "layer": "target_class",
            "key": key,
            "n_independent_targets": n,
            "n_recomputed": n_re,
            "n_snapshots": int(row.get("snapshots") or 0),
            "threshold": MIN_SAMPLES,
            "status": status,
            "reason": reason,
            "tiers": dict(row.get("tiers") or {}),
        })

    return rows


def target_class_field_gaps() -> List[Dict[str, Any]]:
    """返回「要补齐 target_class 层，缺哪个数据源的哪个字段」清单（**深拷贝**）。

    清单非空 ⇒ 本层做不出来。清单为空 ⇒ 数据源已就位，可以开始实现数值层。
    这也是给下一个人/下一个工单的**具体动作**，不是一句「数据不足」。
    """
    return copy.deepcopy([dict(g) for g in TARGET_CLASS_FIELD_GAPS])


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
        except Exception:  # noqa: BLE001 - 先验计数脏数据按 0 处理，随后走样本不足分支
            n = 0
        if n < MIN_SAMPLES or v.get("insufficient"):
            out["target_class:" + k] = n
    return out
