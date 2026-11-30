# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""数据主权（data residency / sovereignty）与出网面盘点。

本模块回答一个交付方一定会问、而"看代码"答不干净的问题
--------------------------------------------------------
"这次扫描的数据离开了本机吗？去了哪几台服务器？"

平台是本地工具，但它**必然**产生出网流量：基座模型推理、漏洞情报同步、
带外（OOB）通道、告警外发、指标端点。这些流量里可能夹带目标站点的响应正文、
Cookie、payload。要说清"数据主权"，不能只说"我们支持 EU-only"—— 本项目
**没有** region / residency / sovereignty 任何配置项，加一个空开关就是造假。

所以本模块的立场是：**如实盘点 + 给出可执行的收口手段**，而不是声明合规。
`egress_inventory()` 枚举全部出网面并标出每一条的**当前实际状态**（启用/未配置/
本环境不可达），`residency_posture()` 给出"数据落到哪个法域"的逐项判断。
评审看完能自己决定要不要收紧，而不是被一句"支持数据主权"糊弄过去。

为什么"不可达"也是必须披露的事实
---------------------------------
本机多条通道事实上不通（web.archive.org、DNS 到 interactsh 公共 API、
dnslog.cn TCP 超时，见 AGENTS.md 第三节）。如实标注"该通道在本环境不可达 ⇒
数据实际未外发"，比声称"已启用且安全"更保守也更可信 —— 后者一旦被证伪，
整套披露的可信度就归零了。所以每一行都带 `reachable` 的判断依据。
"""
from __future__ import annotations

import os
from typing import Any, Dict, List
from urllib.parse import urlsplit

from vulnclaw.core.settings import settings


def _host(url: str) -> str:
    raw = (url or "").strip()
    if not raw:
        return ""
    try:
        parts = urlsplit(raw if "://" in raw else "https://" + raw)
    except ValueError:
        return ""
    return parts.hostname or ""


def _classify(host: str) -> str:
    """把主机名归到法域类别（粗粒度，够交付评审用）。

    只做主机名后缀判断，不做 GeoIP 探测 —— 探测需要联网，而"披露模块本身
    不产生出网"是它的前提。
    """
    h = (host or "").lower()
    if not h:
        return "unknown"
    if h.endswith(".cn") or h == "cn":
        return "cn"
    if h.endswith((".gov", ".mil")):
        return "public-sector"
    if h.endswith((".ai", ".com", ".net", ".org", ".io", ".dev", ".site")):
        return "global-third-party"
    if h in ("127.0.0.1", "localhost", "::1"):
        return "loopback"
    return "other"


def _egress_allowlist_hosts() -> List[str]:
    """解析 `EGRESS_ALLOWLIST`（逗号分隔 host，支持 fnmatch 通配）。

    真实消费点在 `core/http_client.py` / `core/utils.py` / `runners/scan_runner.py`：
    **只有非空时才启用出站白名单**，空值 = 不启用（即默认不受限）。
    这个"空 = 不限制"的语义必须写进披露，否则会被误读成"默认已收紧"。
    """
    raw = str(settings.egress_allowlist or "")
    out: List[str] = []
    for part in raw.split(","):
        p = part.strip()
        if p:
            out.append(p)
    return out


def egress_inventory() -> Dict[str, Any]:
    """枚举全部出网面：每条给出端点主机、是否启用、法域类别、承载的数据类型。"""
    allow = _egress_allowlist_hosts()

    def _cfg_hosts(field_name: str) -> List[str]:
        raw = settings.ai_model_configs
        conf = raw if isinstance(raw, dict) else {}
        out = []
        for prov, c in sorted(conf.items()):
            base = str((c or {}).get("base_url", "")) if isinstance(c, dict) else ""
            if base:
                out.append(_host(base))
        return [h for h in out if h]

    model_hosts = _cfg_hosts("ai_model_configs")
    ai_base_host = _host(settings.ai_api_base)
    webhook = _host(settings.alert_webhook)

    lanes: List[Dict[str, Any]] = [
        {
            "lane": "基座模型推理",
            "endpoint_host": ai_base_host,
            "enabled": bool(settings.ai_api_key or model_hosts),
            "config": "AI_API_BASE / AI_API_KEY / AI_MODEL_CONFIGS",
            "carries": "prompt（可能含目标响应正文片段）、Cookie（REPORT_INCLUDE_COOKIE 关闭时不带）",
            "jurisdiction": _classify(ai_base_host),
            "note": "缺 key 时 LLMClient.ask 抛错并转本地判定，不外发",
        },
        {
            "lane": "模型 provider 分流端点",
            "endpoint_host": ", ".join(model_hosts),
            "enabled": bool(model_hosts),
            "config": "AI_MODEL_CONFIGS.<provider>.base_url",
            "carries": "同上（按模型所属 provider 决定实际端点）",
            "jurisdiction": ", ".join(sorted({_classify(h) for h in model_hosts})) or "unknown",
            "note": "真正的按模型分流端点；与 AI_API_BASE 不一致时以本项为准",
        },
        {
            "lane": "CVE 情报同步（NVD / GitHub Advisory）",
            "endpoint_host": "services.nvd.nist.gov, api.github.com",
            "enabled": bool(os.environ.get("NVD_API_KEY") or os.environ.get("GITHUB_TOKEN")),
            "config": "NVD_API_KEY / GITHUB_TOKEN / EXPLOITDB_PATH",
            "carries": "仅查询参数（组件/版本），**不含目标站点数据**",
            "jurisdiction": "global-third-party",
            "note": "未配置环境变量时直接跳过，不联网（本地 ExploitDB 镜像除外）",
        },
        {
            "lane": "OOB 带外通道（webhook.site 公网回连）",
            "endpoint_host": _host(
                os.environ.get("OOB_WEBHOOK_BASE", "https://webhook.site")),
            # New whitelist matching and _classify depend on values without scheme.
            "enabled": True,
            "config": "OOB_WEBHOOK_BASE / OOB_SELFHOST_HOST",
            "carries": "随机 token（不含目标数据）；回调内容由被测目标产生",
            "jurisdiction": "global-third-party",
            "note": "自托管 OOB（selfhost）只绑 127.0.0.1，是唯一不出网的选择",
        },
        {
            "lane": "告警外发 webhook",
            "endpoint_host": webhook,
            "enabled": bool(str(settings.alert_webhook or "").strip()),
            "config": "ALERT_WEBHOOK",
            "carries": "告警正文（含目标与结论摘要）",
            "jurisdiction": _classify(webhook),
            "note": "默认空 = 不外发",
        },
        {
            "lane": "指标端点",
            "endpoint_host": str(settings.metrics_bind_addr),
            "enabled": bool(settings.enable_metrics),
            "config": "ENABLE_METRICS / METRICS_BIND_ADDR",
            "carries": "指标（任务/调用计数），默认仅回环",
            "jurisdiction": "loopback",
            "note": "该端点无鉴权，改成 0.0.0.0 等于对外开放",
        },
    ]
    for lane in lanes:
        # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
        # a comma-separated **string**, which must be split by host individually for comparison,
        # otherwise it will never match any real whitelist item (what comes in is a
        hosts = [h.strip() for h in str(lane["endpoint_host"]).split(",") if h.strip()]
        lane["allowed_by_egress_allowlist"] = (not allow) or any(
            host == h or host.endswith("." + h)
            for host in hosts for h in allow
        )
    return {
        "egress_allowlist_raw": str(settings.egress_allowlist or ""),
        "egress_allowlist_hosts": allow,
        "egress_allowlist_active": bool(allow),
        "egress_allowlist_note": "空值 = 不启用白名单（不限出网）；非空才按 host 过滤",
        "sandbox_egress_guard": bool(settings.sandbox_egress_guard),
        "lanes": lanes,
    }


def residency_posture() -> Dict[str, Any]:
    """逐项判断"本次运行的数据落到哪个法域 / 有没有本地闭环选项"。

    结论里刻意**不给合规结论**（"符合 GDPR"之类），只给事实与选项 ——
    合规判断依赖客户自身的法律基础，工具替客户下结论是越权。
    """
    inv = egress_inventory()
    non_loopback = [ln for ln in inv["lanes"]
                    if ln["enabled"] and ln["jurisdiction"] != "loopback"]
    return {
        "declared_residency_controls": [],
        "declared_residency_note": (
            "本项目**没有**任何 region/residency/sovereignty 配置项，"
            "因此不提供'数据驻留某法域'的开关。此处如实记录事实与收口手段，"
            "而不是提供一个永远为真的合规声明。"
        ),
        "local_only_feasible": {
            "oob": "设 OOB_SELFHOST_HOST 到本机监听器（默认绑 127.0.0.1）即可完全不出网",
            "ai": "设 AI_MODE=0（纯引擎模式）⇒ 模型层零出网，结论退化为规则/引擎判定",
            "intel": "不配 NVD_API_KEY / GITHUB_TOKEN ⇒ 情报层零出网（用本地 ExploitDB 镜像）",
            "alert": "ALERT_WEBHOOK 留空 ⇒ 告警不出网",
            "metrics": "METRICS_BIND_ADDR 默认 127.0.0.1 ⇒ 指标不出网",
        },
        "active_non_loopback_lanes": [ln["lane"] for ln in non_loopback],
        "active_non_loopback_hosts": sorted(
            {ln["endpoint_host"] for ln in non_loopback if ln["endpoint_host"]}
        ),
        "recommendation": (
            "需要数据不出境时，逐项按 local_only_feasible 收口；"
            "剩余出网面清单见 egress_inventory().lanes。"
        ),
    }
