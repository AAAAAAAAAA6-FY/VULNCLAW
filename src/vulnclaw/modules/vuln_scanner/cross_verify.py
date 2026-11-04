# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""E 方案：交叉验证层（开源工具对照，2026-09-08）

对引擎候选，用独立实现的开源工具做二次判定（对照），结论写入 finding：
  - cross_tool_confirmed  双杀：自研 + 开源工具都判定 → 交叉实锤（审核门 hard proof）
  - cross_tool_pending    自研单点且无差分/交叉证据（业务逻辑类）→ 审核门降档复核
  - cross_tool_checked    本次已尝试对照（成败皆记，供审计）

fail-open 原则：工具缺失 / 超时 / 异常一律保留引擎原判定，绝不影响主流程。
对照覆盖：SSTI/走私/Cache Poison/配置类→Nuclei 定向模板；
SSRF/XXE/LFI-RFI/反序列化/JWT/已知CVE→Nuclei 大类 tag；
业务逻辑（IDOR/竞态/越权）无开源替代 → 规则化（强制差分/双源证据）。
⚠️ 2026-10-15：CMDi→Commix 的对照已移除（commix 结构性不可得，见 _CROSS_SPEC 注释）；
CMDi 的独立 OOB 确认由 engines/web_injection_engines.py 的 cmdi 引擎自身承担。
原则：大类级判据 + 硬证据 + 审核门兜底，不逐类枚举。
"""
from __future__ import annotations

import asyncio
import json
import shutil  # noqa: F401 - 看似未使用，实为测试的 monkeypatch 目标（勿删）
# ⚠️ 上面这行 import 不要删：tests/test_plan_e.py 通过字符串路径
#     monkeypatch.setattr("vulnclaw.modules.vuln_scanner.cross_verify.shutil", fake_sh)
# 替换本模块的 shutil 以模拟"工具缺失"分支。
# 见 docs/records/incidents/2026-09-18-ruff-fix-removed-patch-target.md —— 一次 `ruff --fix` 曾按 F401 把这行 import 删掉，导致该测试与 test_cross_biz_rules_run_no_tool 报 AttributeError。
import tempfile
from pathlib import Path
from typing import Dict, List, Optional

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.task_ledger import ledger_tool_degraded
from vulnclaw.core.utils import vuln_category

# ============================================================
# 对照规格表：(匹配关键字, 规格)
#   kind=nuclei → Nuclei 定向 tags/severity
# ============================================================
_CROSS_SPEC = [
    # 大类级判据（非逐类枚举）：命中即交开源工具对照；未命中走硬证据/审核门兜底。
    # 2026-10-15：原 `(("cmdi", "command", "rce", "命令"), {"kind": "commix", ...})`
    #   条目已删除 —— commix 二进制**结构性不可得**（不在
    #   `core/utils.py::THIRDPARTY_TOOLS` 2706-2865 的 15 项里 ⇒
    #   `python scan.py setup --download-thirdparty` 永远取不到它），
    #   见 _runtime_cache/verify/acc/TOOLS_10_GAP.md §9。
    #   能力未丢：cmdi 引擎本身已做独立 OOB 确认
    #   （`engines/web_injection_engines.py:1009`「支持 interactsh 外带确认」），
    #   且本层 fail-open 语义不变（未命中规格 → 走硬证据/审核门兜底）。
    (("ssti", "el_injection", "模板"),
     {"kind": "nuclei", "nuclei_tags": "ssti,template-injection,el-injection", "severity": "critical,high"}),
    (("smuggl", "走私", "te-cl", "transfer-encoding"),
     {"kind": "nuclei", "nuclei_tags": "http-request-smuggling,request-smuggling", "severity": "Critical"}),
    (("cache", "poison", "缓存投毒"),
     {"kind": "nuclei", "nuclei_tags": "cache-poison,cache-key", "severity": "critical,high"}),
    (("hsts", "csp", "security-header", "安全头", "dnssec", "misconfig", "ssl", "配置"),
     {"kind": "nuclei", "nuclei_tags": "misconfiguration,security-headers", "severity": "critical,high,medium"}),
    (("ssrf",),
     {"kind": "nuclei", "nuclei_tags": "ssrf", "severity": "critical,high"}),
    (("xxe",),
     {"kind": "nuclei", "nuclei_tags": "xxe", "severity": "critical,high"}),
    (("lfi", "rfi", "path_traversal", "path-traversal", "路径穿越", "目录穿越", "文件包含"),
     {"kind": "nuclei", "nuclei_tags": "lfi,path-traversal,rfi", "severity": "critical,high,medium"}),
    (("deserialization", "反序列化"),
     {"kind": "nuclei", "nuclei_tags": "java-deserialization,deserialization,php-deserialization", "severity": "critical,high"}),
    (("jwt", "oauth"),
     {"kind": "nuclei", "nuclei_tags": "jwt,oauth", "severity": "high,medium"}),
    # 已知漏洞组件：cve 模板匹配面大，severity 收敛在高危段；超时/缺失由 fail-open 兜底。
    (("cve", "middleware", "中间件", "framework", "框架", "组件", "已知漏洞"),
     {"kind": "nuclei", "nuclei_tags": "cve", "severity": "critical,high"}),
]

# E3 业务逻辑类：开源无对照 → 规则化（强制差分/双源证据）
_BIZ_HINTS = ("idor", "bola", "bopla", "race", "竞态", "越权", "水平越权",
              "垂直越权", "brute", "撞库", "unauth", "越权访问")


def _find_spec(vuln: Dict) -> Optional[Dict]:
    """按 type/分类匹配对照规格；未命中返回 None。"""
    typ = str(vuln.get("type", ""))
    cat = vuln_category(typ)
    hay = (typ + " " + cat).lower()
    for kws, spec in _CROSS_SPEC:
        for kw in kws:
            if kw in hay:
                return dict(spec)
    return None


def _is_biz(vuln: Dict) -> bool:
    typ = str(vuln.get("type", "")).lower()
    return any(h in typ for h in _BIZ_HINTS)


def _apply_biz_rule(vuln: Dict) -> None:
    """E3：业务逻辑候选必须有差分/双源证据，否则标记 cross_tool_pending（审核门降档）。"""
    ev = str(vuln.get("evidence", ""))
    ev_l = (ev + " " + str(vuln.get("engine_confidence", ""))).lower()
    # 2026-10-30 8092 归因：IDOR 相邻差分线（auth_idor_engines.py scan，
    # method='idor_adjacency'）的 finding 证据写的是"同一会话访问 id=1001 返回与
    # id=1 不同的有效资源"——这就是差分实证（同一会话两次请求 body 身份差分），
    # 但旧 has_diff 只认 evidence 里的"差分/双会话/oracle"字样 ⇒ 被误判
    # "单点无差分证据" → cross_tool_pending=True → 终稿门把 High 压成 Info。
    # 补两类判据：①method 字段本身即差分线署名；②相邻-ID 差分措辞。
    _method = str(vuln.get("method", "") or "").lower()
    has_diff = (
        ("差分" in ev) or ("双会话" in ev) or ("oracle" in ev_l)
        or vuln.get("oracle_observation") or vuln.get("differential")
        or _method.startswith("idor_")
        or ("同一会话访问" in ev and "不同的有效资源" in ev)
    )
    if has_diff:
        return
    if any(vuln.get(k) for k in ("oob_confirmed", "oob_callback", "cross_confirmed")):
        return
    vuln["cross_tool_pending"] = True


def _mark_confirmed(vuln: Dict, tool: str, out: str) -> None:
    """双杀命中：写入交叉实锤与证据。"""
    vuln["cross_tool_confirmed"] = True
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    snippet = "；".join(lines[:3])[:400]
    vuln["cross_tool_evidence"] = f"[{tool} 独立判定命中] {snippet}"
    logger.info(f"🧬 [交叉验证层] 双杀: {vuln.get('type', '')} → {tool}")


def _collect_nuclei_hits(out_file: Optional[Path], result: Dict) -> List[dict]:
    hits: List[dict] = []
    if out_file is not None and out_file.exists():
        for raw in out_file.read_text(encoding="utf-8", errors="replace").splitlines():
            raw = raw.strip()
            if not raw:
                continue
            try:
                hits.append(json.loads(raw))
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                hits.append({"raw": raw})
    if not hits:
        for raw in (result.get("stdout") or "").splitlines():
            raw = raw.strip()
            if not raw:
                continue
            try:
                hits.append(json.loads(raw))
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                if raw and not raw.startswith("["):
                    hits.append({"raw": raw})
    return hits




# ==== 2026-10-25（清单4：单点依赖显式降级）====
# cross_verify 是 nuclei 的**第 3 个** run_tool 调用点（另两个在 cve_nuclei）。
# 本层 fail-open：工具缺失/失败一率返回 None 保留引擎原判定。设计如此，但它
# 同时意味着「交叉验证层整层失效」是完全静默的 —— 报告里看不出哪些 finding
# 本该被二次确认而没有。故补一条结构化降级事件（不影响任何控制流）。
_CROSS_NUCLEI_CAPABILITY = "cross_check"
_CROSS_NUCLEI_FALLBACK_PATH = (
    "rule_based_triage: cross_verify._apply_biz_rule / 硬证据判据（差分·双会话·"
    "OOB）——保留引擎原判定，不写 cross_tool_confirmed（fail-open 不变）"
)


def _cross_nuclei_degrade(url: str, result: Dict) -> None:
    """记录「交叉验证层的 nuclei 对照未执行」（永不 raise）。"""
    reason = str(result.get("error") or result.get("stderr") or "rc!=0 且无输出")[:200]
    try:
        ledger_tool_degraded(
            "nuclei", _CROSS_NUCLEI_CAPABILITY, _CROSS_NUCLEI_FALLBACK_PATH,
            reason=reason, engine="nuclei", target=str(url or ""),
            source="cross_verify", call_site="cross_verify._run_nuclei",
        )
    except Exception:  # noqa: BLE001 - 账本故障不得影响判定
        pass
    try:
        logger.debug(
            f"🧬 [交叉验证层] nuclei 对照未执行（{reason}）⇒ 降级为规则化对照"
        )
    except Exception:  # noqa: BLE001
        pass

async def _run_nuclei(vuln: Dict, spec: Dict) -> Optional[bool]:
    """Nuclei 定向 tags 独立确认。无命中/失败 → False/None（保留引擎判定）。"""
    url = str(vuln.get("url", vuln.get("target", "")) or "")
    if not url:
        return None
    from vulnclaw.core.tool_registry import run_tool
    timeout = int(settings.cross_check_timeout)
    out_file: Optional[Path] = None
    with tempfile.TemporaryDirectory(prefix="cross_nuclei_") as td:
        out_file = Path(td) / "nuclei_out.jsonl"
        args = [
            "-u", url,
            "-severity", spec["severity"],
            "-o", str(out_file),
            "-jsonl", "-silent",
            "-timeout", str(min(timeout, 40)),
            "-tags", spec["nuclei_tags"],
        ]
        # 2026-10-25（清单4）：run_tool **抛异常**时此前一路冒泡到 cross_check_findings
        # 的 except Exception: logger.debug —— debug 级在默认日志级别下不可见，
        # 等于整层静默失效。这里就地收口为与"返回失败"同一条降级路径。
        try:
            result = await run_tool("nuclei", args=args, timeout=timeout)
        except Exception as exc:  # noqa: BLE001 - 对照层 fail-open，绝不向上冒泡
            _cross_nuclei_degrade(url, {"error": f"{type(exc).__name__}: {exc}"})
            return None
        in_file = out_file.read_text(encoding="utf-8", errors="replace") if out_file.exists() else ""
        if not result.get("success") and not in_file:
            # 2026-10-25（清单4）：本层是 fail-open（返回 None ⇒ 保留引擎原判定），
            # 所以「nuclei 不可用」**不会**让扫描失败——正因如此，静默返回 None
            # 会让整层交叉验证悄悄消失：报告里既无 cross_tool_confirmed 也无
            # 任何解释。这里落一条结构化降级事件，写明降级到规则化对照。
            _cross_nuclei_degrade(url, result)
            return None
        hits = _collect_nuclei_hits(out_file, result)
        if hits:
            first = hits[0]
            tid = first.get("template-id") or (first.get("info") or {}).get("name") or "nuclei 模板"
            matched = first.get("matched-at", first.get("host", url))
            out = f"模板 {tid} @ {matched}"
            _mark_confirmed(vuln, f"Nuclei({spec['nuclei_tags']})", out)
            return True
    return False


async def _run_spec(vuln: Dict, spec: Dict) -> Optional[bool]:
    kind = spec.get("kind")
    if kind == "nuclei":
        return await _run_nuclei(vuln, spec)
    return None


async def cross_check_findings(findings: List[dict]) -> int:
    """对候选做开源工具对照，返回实际执行对照的条数。fail-open。"""
    if not settings.cross_check_enabled:
        return 0
    if not findings:
        return 0
    batch = int(settings.cross_check_batch)
    sem = asyncio.Semaphore(max(1, batch))
    checked = 0

    async def _one(vuln: Dict) -> None:
        nonlocal checked
        vuln["cross_tool_checked"] = True
        spec = _find_spec(vuln)
        if spec is None:
            if settings.cross_check_biz_rule and _is_biz(vuln):
                _apply_biz_rule(vuln)
            return
        async with sem:
            try:
                changed = await _run_spec(vuln, spec)
                if changed is not None:
                    checked += 1
            except Exception as exc:  # 对照失败绝不影响原判定  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                logger.debug(f"[交叉验证层] 对照异常（忽略）: {exc}")

    await asyncio.gather(*(_one(v) for v in findings))
    n_confirm = sum(1 for v in findings if v.get("cross_tool_confirmed"))
    n_pending = sum(1 for v in findings if v.get("cross_tool_pending"))
    if n_confirm or n_pending:
        logger.info(f"🧬 [交叉验证层] 对照 {checked} 条：双杀实锤 {n_confirm} / 规则待核 {n_pending}")
    return checked


__all__ = ["cross_check_findings", "_find_spec", "_apply_biz_rule", "_is_biz"]
