# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/chain_orchestrator.py
"""平铺 findings → 攻击链候选的**聚合层**（aggregation only）。

职责边界（三层分工，2026-11-23）
--------------------------------
- 判据层 `core/chain_proof.py`：STRENGTH_*/VERDICT_* 词汇、判据指纹公式、
  逐命题取证（assess_*）——本层只**复用**其词汇与公式，不重复造。
- 验证层 `ai/orchestration/planning/chain_verifier.py`：verify_chain / dry_run /
  execute_chain——链候选产出后的下一步去向。
- 本层：只做「扫描报告 JSON 的平铺 findings → 链候选清单」。不发请求、
  不改判据、不下漏洞结论。

三条铁律（继承 chain_proof 口径）
--------------------------------
1. **候选 ≠ 漏洞**：输出字段显式叫 `chain_candidate`，rationale 尾部固定写
   「候选需按 chain_verifier 验证，不构成漏洞结论」。
2. **低误报（一环一证）**：模式的 requires 里**每个**谓词槽都至少命中一条
   finding，且不同槽**不得由同一条** finding 充当（同一观测不得身兼两环），
   并且全部命中发生在**同一个 host** 内；缺一环 ⇒ 不出候选。
3. **fail-closed**：输入畸形（非 dict / findings 非列表）/ 无法归组 ⇒
   返回 `[]`，绝不硬凑候选。

指纹口径（与 chain_proof 的关系）
--------------------------------
chain_id 复用 chain_proof 判据指纹的**同款公式**::

    sha256("<claim_id>|<predicate_version>")[:16]

其中 claim_id 取「chain:<pattern_key>|<hosts 升序逗号串>」，
predicate_version 取 CHAIN_ID_PREDICATE_VERSION。
为什么生产侧**不直接 import** chain_proof 里那个已被废弃的弱指纹函数：
它只覆盖 claim_id + version 两个字段，tests/test_chain_no_dead_branch.py
已把它钉为「生产禁用」（同判据版本被不同 scope 复用时会误继承旧见证）。
本层用它**同款公式**做候选身份——候选身份不是判据冻结，且 claim_id 自带
pattern + hosts 的 scope，指纹天然随 scope 变化。tests/test_chain_orchestrator.py
在**测试侧** import 该函数做逐字节一致断言（import 守卫），并钉住本文件
不得出现该函数名（与 test_chain_no_dead_branch 同口径）。
"""
from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

from vulnclaw.core.chain_proof import (
    STRENGTH_STATIC_ONLY,
    VERDICT_INCONCLUSIVE,
)

__all__ = [
    "CHAIN_PATTERNS",
    "CHAIN_ID_PREDICATE_VERSION",
    "MAX_INVOLVED_FINDINGS",
    "aggregate_chains",
]

#: 候选指纹的判据版本（写入指纹原文；升版即换身份）
CHAIN_ID_PREDICATE_VERSION = "1"

#: 每条链 involved_findings 的硬上限（防巨型报告刷屏）
MAX_INVOLVED_FINDINGS = 20

#: 候选 rationale 的固定尾缀（铁律 1 的机械形态）
_CANDIDATE_TAIL = "；候选需按 chain_verifier 验证，不构成漏洞结论。"

#: 报告外壳键的取用优先序（对齐 core/adjudication.py envelope 口径的子集）
_ENVELOPE_KEYS: Tuple[str, ...] = ("findings", "vulnerabilities", "results", "issues")

# ============================================================
# CHAIN_PATTERNS：链模式规则表（requires 每项 = 一个谓词槽）
# ============================================================
# 谓词槽 = {"field": "type"|"url"|"any", "regex": str, "label": str}
#   · field=type → 只看 finding 的 type 关键词
#   · field=url  → 只看 finding 的 url
#   · field=any  → type + url 联合聚合
# 成链条件：所有槽各命中 ≥1 条 finding、槽间互不共用 finding、且同 host。
CHAIN_PATTERNS: Tuple[Dict[str, Any], ...] = (
    {
        "key": "api_surface_takeover",
        "name": "接口面接管链",
        "requires": (
            {"field": "url",
             "regex": r"/openapi\.json|/swagger|swagger\.(json|yaml)|api[-_]?docs",
             "label": "接口文档暴露"},
            {"field": "type",
             "regex": r"弱口令|weak[-_ ]?credential|credential[-_ ]?(enum|stuff)|auth[-_ ]?enum|brute|default[-_ ]?cred",
             "label": "认证弱点"},
        ),
        "chain_risk": "high",
        "rationale": "接口文档把完整端点清单摊给攻击者，认证弱点（弱口令/枚举）即可对齐到具体接口逐个击破 ⇒ 接口面接管",
    },
    {
        "key": "oob_rce_confirmed",
        "name": "RCE 实锤链",
        "requires": (
            {"field": "type",
             "regex": r"oob|带外|外带|dns[-_ ]?log|dnslog|回调",
             "label": "OOB 回调证据"},
            {"field": "type",
             "regex": r"命令注入|command[-_ ]?inject|cmd[-_ ]?inject|cmdi|\brce\b|远程代码执行|代码执行",
             "label": "命令/代码注入"},
        ),
        "chain_risk": "critical",
        "rationale": "带外回调证明注入点真的出网（不是回显幻觉），叠加命令/代码注入 ⇒ 从注入面到系统执行的实锤通路",
    },
    {
        "key": "upload_landing_spread",
        "name": "落点扩散链",
        "requires": (
            {"field": "type",
             "regex": r"上传|upload",
             "label": "文件上传点"},
            {"field": "any",
             "regex": r"备份|backup|\.(bak|old|orig|save)\b|源码|source[-_ ]?code|/\.git|/\.svn|/\.env",
             "label": "源码/备份泄露"},
        ),
        "chain_risk": "high",
        "rationale": "上传点给出落地面，源码/备份泄露给出服务端结构与密钥 ⇒ 落点内容可被进一步扩散利用",
    },
    {
        "key": "graphql_unauth_schema",
        "name": "GraphQL 数据链候选",
        "requires": (
            {"field": "any",
             "regex": r"graphql|graph\.ql",
             "label": "GraphQL 端点"},
            {"field": "type",
             "regex": r"introspect|内省|未授权|unauthorized|unauth|schema[-_ ]?(dump|leak)",
             "label": "未授权 introspection"},
        ),
        "chain_risk": "high",
        "rationale": "GraphQL 端点叠加未授权 introspection ⇒ 全量 schema 自曝，数据面查询入口直接暴露给攻击者",
    },
    {
        "key": "cred_to_admin_panel",
        "name": "凭据→后台接管链",
        "requires": (
            {"field": "type",
             "regex": r"凭据|credential|口令|密码|password|secret|token[-_ ]?(泄露|leak)",
             "label": "凭据泄露/弱点"},
            {"field": "any",
             "regex": r"后台|管理|admin|manage|console|dashboard",
             "label": "后台/管理面"},
        ),
        "chain_risk": "high",
        "rationale": "凭据面（泄露/弱口令）对上后台管理面 ⇒ 最短路径的权限接管候选",
    },
    {
        "key": "ssrf_internal_reach",
        "name": "SSRF→内网资源链",
        "requires": (
            {"field": "type",
             "regex": r"ssrf|服务端请求伪造|服务端出站|server[-_ ]?side[-_ ]?request",
             "label": "SSRF 注入点"},
            {"field": "any",
             "regex": r"内网|internal|127\.0\.0\.1|169\.254|metadata|元数据|file://",
             "label": "内网/元数据指示"},
        ),
        "chain_risk": "high",
        "rationale": "SSRF 注入点叠加内网/云元数据指示 ⇒ 内网横移与凭据元数据读取的候选通路",
    },
)

# 预编译：坏正则在 import 期即失败（fail-fast），运行期不再碰正则异常。
# 与 CHAIN_PATTERNS 按下标一一对应；不把编译产物塞回公共常量（保持注册表纯净）。
_COMPILED: List[List[Tuple[str, Any]]] = []
for _pattern in CHAIN_PATTERNS:
    _COMPILED.append([
        (_slot["field"], re.compile(_slot["regex"], re.I))
        for _slot in _pattern["requires"]
    ])


def _text_of(finding: Dict[str, Any], field: str) -> str:
    """按谓词槽取字段文本。容器型值一律当空串（不猜测、不 str 化整个容器）。"""
    if field == "url":
        value = finding.get("url")
        return value.strip() if isinstance(value, str) else ""
    if field == "type":
        value = finding.get("type")
        if value is None or isinstance(value, (dict, list, tuple, set)):
            return ""
        return str(value).strip()
    # field == "any"：type + url 联合聚合
    return _text_of(finding, "type") + " " + _text_of(finding, "url")


def _host_of(finding: Dict[str, Any]) -> str:
    """host 归一：优先显式 host 字段，其次从 url 提取 hostname（小写、去端口）。"""
    host = finding.get("host")
    if isinstance(host, str) and host.strip():
        return host.strip().lower()
    url = finding.get("url")
    if isinstance(url, str) and url.strip():
        try:
            hostname = urlparse(url.strip()).hostname
        except Exception:  # noqa: BLE001 - 畸形 URL 不参与归组（fail-closed）
            return ""
        if hostname:
            return hostname.strip().lower()
    return ""


def _extract_findings(report: Dict[str, Any]) -> Optional[List[Any]]:
    """按 envelope 口径取 findings 平铺列表；没有列表形态的外壳键 ⇒ None。"""
    for key in _ENVELOPE_KEYS:
        value = report.get(key)
        if isinstance(value, list):
            return value
    return None


def _group_by_host(
    findings: Sequence[Any],
) -> Dict[str, List[Tuple[int, Dict[str, Any]]]]:
    """按 host 归组。非 dict 元素与无 host/url 身份的元素直接跳过（fail-closed）。"""
    groups: Dict[str, List[Tuple[int, Dict[str, Any]]]] = {}
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            continue
        host = _host_of(finding)
        if not host:
            continue
        groups.setdefault(host, []).append((index, finding))
    return groups


def _match_slots(
    preds: Sequence[Tuple[str, Any]],
    group: Sequence[Tuple[int, Dict[str, Any]]],
) -> Optional[List[List[int]]]:
    """所有谓词槽各命中 ≥1 条且槽间不共用 finding ⇒ 返回各槽命中下标；否则 None。

    「一环一证」：同一 finding 不得同时充当同一条链的两个环（低误报铁律）。
    槽数 ≤3，回溯开销可忽略。
    """
    slots: List[List[int]] = []
    for field, rx in preds:
        hits = [i for (i, _f) in group if rx.search(_text_of(_f, field))]
        if not hits:
            return None
        slots.append(hits)

    used: set = set()

    def _assign(k: int) -> bool:
        if k == len(slots):
            return True
        for i in slots[k]:
            if i in used:
                continue
            used.add(i)
            if _assign(k + 1):
                return True
            used.discard(i)
        return False

    return slots if _assign(0) else None


def _slim(finding: Dict[str, Any], host: str) -> Dict[str, Any]:
    """involved_findings 的瘦身形态（evidence 截断，防巨型报告刷屏）。"""
    evidence = (finding.get("evidence") or finding.get("proof")
                or finding.get("detail") or finding.get("description") or "")
    url = finding.get("url")
    return {
        "type": str(finding.get("type") or ""),
        "url": url.strip() if isinstance(url, str) else "",
        "host": host,
        "severity": str(finding.get("severity") or ""),
        "evidence": str(evidence)[:160],
    }


def _chain_fingerprint(
    claim_id: Any,
    predicate_version: Any = CHAIN_ID_PREDICATE_VERSION,
) -> str:
    """chain_proof 判据指纹的**同款公式**（sha256(claim_id|version)[:16]）。

    为什么不直接 import 那个已废弃的弱指纹函数：见模块 docstring「指纹口径」
    ——生产禁用由 tests/test_chain_no_dead_branch.py 钉住；本层的公式复用由
    tests/test_chain_orchestrator.py 的测试侧 import 断言钉住（逐字节一致）。
    """
    raw = "%s|%s" % (str(claim_id or ""), str(predicate_version or "1"))
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]


def aggregate_chains(report_json: Any) -> List[Dict[str, Any]]:
    """平铺 findings → 链候选清单（candidate ≠ 漏洞）。

    - 无命中 ⇒ []；输入畸形（非 dict / findings 非列表）⇒ []（fail-closed）。
    - 按 host 聚合 → 逐模式匹配（一环一证，槽间不共用 finding）。
    - 每条候选字段：chain_candidate / chain_id / pattern / pattern_name /
      hosts / involved_findings（≤MAX_INVOLVED_FINDINGS）/ chain_risk /
      evidence_strength / verdict / matched_evidence / rationale。
      evidence_strength 恒为 chain_proof 的 STRENGTH_STATIC_ONLY、verdict 恒为
      VERDICT_INCONCLUSIVE：聚合层只有静态线索，没有执行证据——这与
      chain_proof 的铁律一致（static_only 永远不等于已验证）。
    """
    try:
        if not isinstance(report_json, dict):
            return []
        raw_findings = _extract_findings(report_json)
        if raw_findings is None:
            return []
        groups = _group_by_host(raw_findings)
        out: List[Dict[str, Any]] = []
        for pattern_index, pattern in enumerate(CHAIN_PATTERNS):
            preds = _COMPILED[pattern_index]
            for host in sorted(groups):
                group = groups[host]
                if _match_slots(preds, group) is None:
                    continue
                touched: List[int] = []
                seen: set = set()
                for field, rx in preds:
                    for i, finding in group:
                        if i in seen:
                            continue
                        if rx.search(_text_of(finding, field)):
                            seen.add(i)
                            touched.append(i)
                by_index = dict(group)
                involved = [
                    _slim(by_index[i], host)
                    for i in sorted(touched)[:MAX_INVOLVED_FINDINGS]
                ]
                claim_id = "chain:%s|%s" % (pattern["key"], ",".join(sorted({host})))
                out.append({
                    "chain_candidate": True,
                    "chain_id": _chain_fingerprint(claim_id),
                    "pattern": pattern["key"],
                    "pattern_name": pattern["name"],
                    "hosts": [host],
                    "involved_findings": involved,
                    "chain_risk": pattern["chain_risk"],
                    "evidence_strength": STRENGTH_STATIC_ONLY,
                    "verdict": VERDICT_INCONCLUSIVE,
                    "matched_evidence": [slot["label"] for slot in pattern["requires"]],
                    "rationale": str(pattern["rationale"]) + _CANDIDATE_TAIL,
                })
        return out
    except Exception:  # noqa: BLE001 - 聚合层任何异常都不得产出候选（fail-closed）
        return []
