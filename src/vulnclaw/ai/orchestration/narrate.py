# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""AI 报告叙述（narrate）—— 用业务语言写"危害"，替代纯模板拼接。

问题（查证实证，2026-09-16）
--------------------------
- **修复建议 = 静态映射表**：`phases_report._match_cwe`（对 `type` 做子串匹配 →
  查 CWE/OWASP/建议列表）后直接 `v.setdefault("remediation", list(suggestions))`
  套模板；`core/report_generator.py` 里还有一张重复的 `OWASP_REMEDIATION` 表。
- **完全没有 `impact` / `narrative` 字段**：危害描述散落在各引擎硬编码的中文串里
  （如 `auth_engines.py:2165`），跨引擎口径不一，且**不含业务语义** ——
  而"能偷什么数据、能做什么操作"恰恰是 SRC 审核与修复优先级判断的依据。

本模块补上这一层：为**高价值发现**生成
  * ``impact``         —— 业务语言危害（能读/改什么数据、能做哪些操作）；
  * ``remediation_ai`` —— 针对该目标该端点的**具体**修复建议（独立字段，不覆盖引擎自带建议）；
  * ``narrative``      —— 一句话可读总结（供报告摘要节使用）。

设计原则（保守 + 成本控制）
--------------------------
1. **只对高价值发现做**（默认 severity ∈ {Critical, High}）。实测 8090 报告里
   76% 是 Info —— 给 Low/Info 写 narrative 是纯烧钱且无人读。
2. **按 vuln type 聚簇，一次 LLM 调用处理多簇**：同一类型的多条发现共享一段危害叙述
   （危害语义与**类型**强相关、与具体端点弱相关），token 成本降一个量级。
   每簇只带一条代表性样本（url/param/engine）作为语境。
3. **绝不覆盖既有字段**：
   - ``impact`` 仅在缺失时写入；
   - ``remediation`` **一律不动**（引擎作者写的修复建议通常比通用 AI 输出更准确、
     更贴合该漏洞的具体触发点）；AI 结果写进独立的 ``remediation_ai``，
     由人决定是否采纳。
4. **严格校验防幻觉**：AI 返回的每条必须能对应到一个**真实存在**的 type（精确匹配），
   对不上的整条丢弃 —— 否则会把别的漏洞的建议安到本漏洞头上。
5. **fail-open**：开关关闭 / 无高价值发现 / LLM 不可用 / 解析失败 → 原样返回，绝不抛；
   本模块只做"附加信息"，**任何失败都不影响报告落盘**。
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List

from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.settings import settings

__all__ = ["narrate_findings", "parse_narratives", "HIGH_VALUE_SEVERITIES", "apply_narratives"]

HIGH_VALUE_SEVERITIES = ("Critical", "High")
MAX_TYPE_CLUSTERS = settings.narrate_max_type_clusters


def _sev(f: Dict[str, Any]) -> str:
    return str(f.get("severity") or "").strip().capitalize()


def _clusters(findings: List[Dict[str, Any]], high_value) -> List[Dict[str, Any]]:
    """把高价值发现按 type 聚簇（每簇保留一条代表样本 + 严重度最高的成员）。

    聚簇而非逐条：同一 type 的多条发现（如同一类 XSS 打在 10 个参数上）
    危害叙述几乎相同，逐条调用是重复付费。
    """
    buckets: Dict[str, Dict[str, Any]] = {}
    for f in findings:
        if not isinstance(f, dict):
            continue
        if _sev(f) not in high_value:
            continue
        t = str(f.get("type") or "").strip()
        if not t:
            continue
        b = buckets.get(t)
        if b is None:
            buckets[t] = {"type": t, "sample": f, "count": 1}
        else:
            b["count"] += 1
    order = {s: i for i, s in enumerate(high_value)}
    return sorted(buckets.values(), key=lambda b: order.get(_sev(b["sample"]), 99))


def _build_prompt(clusters: List[Dict[str, Any]], target: str) -> str:
    lines = []
    for i, c in enumerate(clusters):
        s = c["sample"]
        lines.append(
            f"[{i}] type={c['type']} | 命中数={c['count']} | sev={_sev(s)}"
            f" | 例: url={str(s.get('url') or '')[:100]} param={s.get('parameter')}"
            f" | engine={s.get('engine') or s.get('bundle_engine') or '-'}"
        )
    return f"""你是渗透测试报告撰写者。下面是本次扫描在目标上的**高价值**发现（按漏洞类型聚合）。
请为**每一个** type 写出三样东西：

目标: {target}
发现类型列表：
{chr(10).join(lines)}

要求：
- `impact`：**业务语言**说明危害 —— 攻击者最终能读取/修改哪些数据、能执行哪些操作。
  不要写"存在安全风险"这类空话，要具体（如"可读取全部用户手机号与收货地址"）。
- `remediation`：**具体可执行**的修复建议（2-4 条），要针对该类型在本目标上的表现，
  例如指明应参数化查询 / 校验归属 / 输出编码到具体上下文，而不是泛泛的"加强安全"。
- `narrative`：一句话总结（<=60 字），供报告摘要使用。
- 只针对给出的 type，**不要新增**其它漏洞类型。
- 不确定某类型的实际影响时，按该漏洞类型的**通用最坏影响**描述，但不要臆造具体数据表名、
  不要臆造未观测到的接口。

只输出 JSON，不要任何其它文字：
{{"items": [{{"type": "上面列表中精确的 type 字符串",
  "narrative": "...", "impact": "...", "remediation": ["...", "..."]}}]}}"""


def parse_narratives(raw: str, valid_types: List[str]) -> Dict[str, Dict[str, Any]]:
    """解析并严格校验 AI 输出，返回 ``{type: {narrative, impact, remediation}}``。

    只接受 ``type`` **精确命中** `valid_types` 的条目（防幻觉把建议安错漏洞）。
    """
    if not raw or not valid_types:
        return {}
    valid = set(valid_types)
    text = str(raw).strip()
    cands = [text]
    m = re.search(r"\{[\s\S]*\}", text)
    if m:
        cands.append(m.group(0))
    data = None
    for c in cands:
        try:
            data = json.loads(c)
            break
        except (json.JSONDecodeError, TypeError):
            continue
    if not isinstance(data, dict):
        return {}
    items = data.get("items")
    if not isinstance(items, list):
        return {}
    out: Dict[str, Dict[str, Any]] = {}
    for it in items:
        if not isinstance(it, dict):
            continue
        t = str(it.get("type") or "").strip()
        if t not in valid:
            continue
        if t in out:
            continue
        rem = it.get("remediation")
        if isinstance(rem, str):
            rem = [rem]
        if not isinstance(rem, list):
            rem = []
        rem_clean = [str(x).strip() for x in rem if str(x).strip()][:4]
        out[t] = {
            "narrative": str(it.get("narrative") or "").strip(),
            "impact": str(it.get("impact") or "").strip(),
            "remediation": rem_clean,
        }
    return out


def apply_narratives(findings: List[Dict[str, Any]], mapping: Dict[str, Dict[str, Any]],
                     high_value=HIGH_VALUE_SEVERITIES) -> int:
    """把叙述回填到 findings（**只增不改**），返回被增强的 finding 数。

    - ``impact`` / ``narrative``：仅在缺失时写入（不覆盖引擎或其它环节已有的值）；
    - ``remediation_ai``：新字段；**绝不触碰 ``remediation``**（引擎自带建议优先）；
    - 只作用于高价值严重度的 finding（与聚簇口径一致，避免给 Info 也挂上 narrative）。
    """
    n = 0
    for f in findings:
        if not isinstance(f, dict):
            continue
        if _sev(f) not in high_value:
            continue
        info = mapping.get(str(f.get("type") or "").strip())
        if not info:
            continue
        touched = False
        if info.get("impact") and not f.get("impact"):
            f["impact"] = info["impact"]
            touched = True
        if info.get("narrative") and not f.get("narrative"):
            f["narrative"] = info["narrative"]
            touched = True
        if info.get("remediation") and not f.get("remediation_ai"):
            f["remediation_ai"] = list(info["remediation"])
            touched = True
        if touched:
            n += 1
    return n


async def narrate_findings(orch, *, max_clusters: int = MAX_TYPE_CLUSTERS) -> int:
    """为高价值发现生成 impact/remediation_ai/narrative，返回被增强的 finding 数。

    fail-open：开关关闭 / 无高价值发现 / LLM 异常 / 解析失败 → 返回 0，绝不抛。
    """
    if not settings.ai_narrate_enabled:
        logger.debug("[narrate] 开关关闭，跳过")
        return 0
    findings = getattr(orch, "findings", None) or []
    try:
        clusters = _clusters(findings, HIGH_VALUE_SEVERITIES)[:max_clusters]
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"[narrate] 聚簇失败: {exc}")
        return 0
    if not clusters:
        logger.debug("[narrate] 无高价值发现，跳过")
        return 0

    prompt = _build_prompt(clusters, str(getattr(orch, "target", "") or ""))
    try:
        raw = await orch._ask_ai(
            prompt,
            system="你是渗透测试报告撰写者，只输出 JSON。",
            temperature=0.3,
            max_tokens=2500,
            task_type="report",
            usage_site="ai_narrate",
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"[narrate] LLM 调用失败（不影响报告）: {exc}")
        return 0

    mapping = parse_narratives(raw, [c["type"] for c in clusters])
    if not mapping:
        logger.debug("[narrate] AI 未产出可用叙述")
        return 0
    try:
        n = apply_narratives(findings, mapping)
    except Exception:  # noqa: BLE001
        audit_suppressed()
        return 0
    logger.info(f"[narrate] {len(clusters)} 个类型簇 → 增强 {n} 条高价值发现")
    return n
