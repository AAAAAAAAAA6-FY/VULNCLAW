# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""AI 跨引擎关联（correlate）—— 把已验证的发现串成攻击链。

问题（查证实证，2026-09-16）
--------------------------
本项目原有的"关联"**只有确定性规则**：
- `phases_executor._run_chain_router`：按 `f["type"]` 字符串匹配串两条硬编码链
  （SSRF→内网/Redis、上传/LFI→RCE）；
- `planning/planner`：确定性后向搜索（docstring 自述 deterministic）。

**AI 语义关联为零** —— "A 漏洞 + B 漏洞放在一起比单独看严重得多"这类判断从未存在过。
本模块补上该层。

为什么值得做
------------
安全报告里，"XSS（可窃取管理员会话）+ 后台任意文件读取（可读配置）"放在一起时，
危害等级与处置优先级都不同于两条独立中危 —— SRC 也按此定级。
链的价值不在于"更精确的利用"，而在于**危害的语义聚合**。

设计原则（保守优先）
--------------------
1. **只吃"已确认"的发现**（`verdict == "confirm"`）。理由：误报串成链会把危害
   放大到不可信，比漏掉潜在链更坏（本项目的低误报优先原则）。
2. **至少 2 个发现才成链**：单点发现不是链，避免把普通 finding 换个名字重报一遍
   （那只会制造重复条目、污染报告统计）。
3. **严格校验 AI 输出**：链引用的索引必须真实存在且在范围内（防幻觉引用）、
   不得重复引用同一发现、title 非空。不合规的链**整条丢弃**。
4. **链 finding 不自称 confirm**：它是推理产物而非实测结论，`verdict` 固定为
   `likely`，并把被引用的发现索引写进 `chain_of` 供人工审计溯源。
5. **fail-open**：无 LLM / 解析失败 / 超时 / 开关关闭 → 返回空列表，
   绝不影响扫描主流程与报告落盘。

与既有 chain 机制的边界
----------------------
- `chain_router`（确定性规则）→ 产出**可执行的后续动作**（去实测）。
- 本模块（AI 语义）→ 产出**危害聚合的链级陈述**（供人读、供定级）。
两者互补，不互相替代。
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional

from vulnclaw.core.logger import audit_suppressed, logger
from vulnclaw.core.settings import settings

__all__ = ["correlate_findings", "build_chain_finding", "parse_chains"]

MAX_FINDINGS_TO_LLM = settings.correlate_max_findings_to_llm
_VALID_SEVERITY = ("Critical", "High", "Medium", "Low", "Info")
_SEV_RANK = {s: i for i, s in enumerate(_VALID_SEVERITY)}


def _severity_rank(sev: str) -> int:
    return _SEV_RANK.get(str(sev or "").strip().title(), len(_VALID_SEVERITY))


def _confirmed_findings(orch) -> List[Dict[str, Any]]:
    """挑出"已确认"的发现（correlate 的唯一输入口径）。

    三档里只取 confirm —— likely/suspicious 都是"待人工复核"，把它们串成链
    等于用未证实的材料推导结论，会把不可信程度相乘。
    """
    out: List[Dict[str, Any]] = []
    for f in (getattr(orch, "findings", None) or []):
        if not isinstance(f, dict):
            continue
        if str(f.get("verdict") or "") == "confirm":
            out.append(f)
    return out


def _brief(finding: Dict[str, Any], idx: int) -> str:
    """把一条发现压成一行给 LLM 看（省 token，但保留可判定的关键字段）。"""
    ev = str(finding.get("evidence") or "")[:160].replace("\n", " ")
    return (
        f"[{idx}] type={finding.get('type')} | url={str(finding.get('url') or '')[:110]}"
        f" | param={finding.get('parameter')} | sev={finding.get('severity')}"
        f" | engine={finding.get('engine') or finding.get('bundle_engine') or '-'}"
        f" | evidence={ev}"
    )


def _build_prompt(items: List[Dict[str, Any]], target: str) -> str:
    lines = [_brief(f, i) for i, f in enumerate(items)]
    return f"""你是渗透测试报告负责人。下面是同一次扫描中**已确认**的漏洞发现。
请判断：**哪些发现组合起来会形成危害更大的攻击链**（单个看是中危、串起来是高危/Critical）？

目标: {target}

发现列表：
{chr(10).join(lines)}

要求：
- 只做**危害聚合**判断，不要臆造未列出的漏洞、不要臆造不存在的接口或凭据。
- 一条链至少引用 2 个发现；引用必须是上面真实存在的编号。
- 若某条链的成立需要"额外的、列表中未体现的前提"（例如需要管理员在线、
  需要目标开启某个未观测的服务），必须在 `precondition` 里写明；无法合理的直接不输出。
- 若这些发现**之间没有值得串联的组合**，就输出空数组（宁缺勿滥）。
- severity 取"这条链整体造成的危害"，不是链内最高值。

只输出 JSON，不要任何其它文字：
{{"chains": [{{"title": "简短标题（如 XSS窃取管理员会话→后台接管）",
  "severity": "Critical|High|Medium|Low",
  "indexes": [0, 3],
  "kill_chain": "A 如何导致 B（一到两句，业务语言）",
  "impact": "攻击者最终能做到什么（业务语言，说明能读/改什么数据、能做哪些操作）",
  "precondition": "成立前提（无则写 无）",
  "confidence": "high|medium|low"}}]}}"""


def parse_chains(raw: str, n_items: int) -> List[Dict[str, Any]]:
    """解析并**严格校验** LLM 返回的链（防幻觉引用）。

    校验项：JSON 可解析 → `chains` 是列表 → 每条链 indexes 为长度≥2 的整数列表、
    全部在 [0, n_items) 范围内、无重复 → title 非空。任一不满足即丢弃该链。
    """
    if not raw:
        return []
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
        return []
    chains = data.get("chains")
    if not isinstance(chains, list):
        return []
    ok: List[Dict[str, Any]] = []
    for ch in chains:
        if not isinstance(ch, dict):
            continue
        if not str(ch.get("title") or "").strip():
            continue
        idxs = ch.get("indexes")
        if not isinstance(idxs, list) or len(idxs) < 2:
            continue
        clean: List[int] = []
        bad = False
        for x in idxs:
            if isinstance(x, bool) or not isinstance(x, int):
                bad = True
                break
            if x < 0 or x >= n_items or x in clean:
                bad = True
                break
            clean.append(x)
        if bad or len(clean) < 2:
            continue
        ch = dict(ch)
        ch["indexes"] = clean
        ok.append(ch)
    return ok


def build_chain_finding(chain: Dict[str, Any], items: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """把一条校验过的链转成 finding（不修改输入）。

    - `verdict` 固定 `likely`（推理产物，**不得自称 confirm**）；
    - `severity` 若非法则取链内最高（不虚高：取链成员的真实最高值）；
    - `chain_of` 记录被引用的发现（索引 + type + url），供人工审计溯源；
    - 不写 `engine`/`bundle_engine`：链不是任何单一引擎的产物，**不伪造归属**。
    """
    idxs = chain.get("indexes") or []
    members = [items[i] for i in idxs if 0 <= i < len(items)]
    if len(members) < 2:
        return None
    _sev = str(chain.get("severity") or "").strip().title()
    if _sev not in _VALID_SEVERITY:
        _sev = min((str(m.get("severity") or "Info") for m in members), key=_severity_rank)
    title = str(chain.get("title") or "").strip()
    steps = "\n".join(
        f"  {n + 1}. [{m.get('severity')}] {m.get('type')} @ {m.get('url')}"
        for n, m in enumerate(members)
    )
    evidence = (
        f"【攻击链】{chain.get('kill_chain') or title}\n"
        f"【链内发现】\n{steps}\n"
        f"【成立前提】{chain.get('precondition') or '无'}\n"
        f"（本条目由 AI 跨引擎关联产出，非单一引擎实测结论；verdict=likely 待人工复核）"
    )
    return {
        "url": str(members[0].get("url") or ""),
        "type": f"攻击链-{title}",
        "parameter": "",
        "severity": _sev,
        "verdict": "likely",
        "evidence": evidence,
        "impact": str(chain.get("impact") or ""),
        "kill_chain": str(chain.get("kill_chain") or ""),
        "precondition": str(chain.get("precondition") or ""),
        "confidence": str(chain.get("confidence") or ""),
        "source": "ai_correlate",
        "chain_of": [
            {"type": m.get("type"), "url": m.get("url"), "parameter": m.get("parameter"),
             "severity": m.get("severity"), "engine": m.get("engine") or m.get("bundle_engine")}
            for m in members
        ],
    }


async def correlate_findings(orch, *, max_findings: int = MAX_FINDINGS_TO_LLM) -> List[Dict[str, Any]]:
    """对一次扫描的**已确认**发现做 AI 关联，返回链级 finding 列表（可能为空）。

    fail-open：开关关闭 / 已确认发现不足 2 条 / LLM 不可用 / 解析失败 → 返回 []。
    """
    if not settings.ai_correlate_enabled:
        logger.debug("[correlate] 开关关闭，跳过")
        return []
    try:
        confirmed = _confirmed_findings(orch)
    except Exception as exc:  # noqa: BLE001 - 容错路径，单点解析/网络失败不得中断编排主流程
        logger.debug(f"[correlate] 收集已确认发现失败: {exc}")
        return []
    if len(confirmed) < 2:
        logger.debug(f"[correlate] 已确认发现仅 {len(confirmed)} 条（<2），无链可成")
        return []

    items = sorted(confirmed, key=lambda f: _severity_rank(str(f.get("severity") or "")))[:max_findings]
    target = str(getattr(orch, "target", "") or "")
    prompt = _build_prompt(items, target)
    try:
        raw = await orch._ask_ai(
            prompt,
            system="你是渗透测试报告负责人，只输出 JSON。",
            temperature=0.2,
            max_tokens=1500,
            task_type="correlate",
            usage_site="ai_correlate",
        )
    except Exception as exc:  # noqa: BLE001 - 容错路径，单点解析/网络失败不得中断编排主流程
        logger.debug(f"[correlate] LLM 调用失败（不影响报告）: {exc}")
        return []

    chains = parse_chains(raw, len(items))
    if not chains:
        logger.debug(f"[correlate] LLM 未产出可用链（候选 {len(items)} 条）")
        return []
    out: List[Dict[str, Any]] = []
    for ch in chains:
        try:
            cf = build_chain_finding(ch, items)
        except Exception:  # noqa: BLE001 - 容错路径，单点解析/网络失败不得中断编排主流程
            audit_suppressed()
            continue
        if cf:
            out.append(cf)
    logger.info(f"[correlate] 候选 {len(items)} 条 → 产出 {len(out)} 条链级发现")
    return out
