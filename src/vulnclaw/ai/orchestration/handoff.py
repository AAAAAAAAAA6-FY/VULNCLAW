# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under the GNU Affero General Public License v3.0 or later.

"""移交包（handoff）—— 把扫描器**无法自动确认**的可疑情况打包给外部强 AI。

要解决的问题（查证实证，2026-09-17）
----------------------------------
扫描器的确定性引擎 + 内置 AI 能自动确认大部分问题，但总有一批**判不了**的：
  - 低置信 finding（`verdict ∈ {likely, suspicious}`，多模型投票没结论）；
  - 线索桶里的可疑点（`context.review_clues`，例如 WAF 拦截后无法绕过、
    响应语义模糊、需要业务理解才能判"什么叫成功"）；
  - 需要多步前置操作（要测支付绕过得先登录→加购物车→下单，但扫描器不持有管理员账号）；
  - 需要更强推理或创造力（疑似 0day 特征、异常响应形态）。

这些**不是"没价值"，而是"当前执行者判不了"**。正确做法不是丢弃，
而是打包成**结构化、自解释**的移交包，交给更强的推理者（IDE 里的 AI 助手或人工），
由它判断值不值得深挖、给出具体步骤，再回传执行。

查证结论（关键：**出口零件大多已存在，只是一直没接线**）
----------------------------------------------------
| 零件 | 现状 |
|---|---|
| verdict 三档 `confirm/likely/suspicious` | ✅ 已在运行（`orchestrator_stream._classify_finding_verdict`） |
| "待人工复核"桶 `_pending_review` | ✅ 已进 report.json（`phases_report.py:458`） |
| 线索桶 `context.review_clues` | ✅ 已采集（含 WAF 线索，`ai/core.py:3020`） |
| `core/review_exporter.export_review_manifest` | ⚠️ 写好了但**全项目零调用**，且本身有 async/await bug（本轮已修） |
| MCP `report.get` / `finding.review` | ✅ 已有对外出口与回传通道 |
| **打包成单个 handoff JSON 的组件** | ❌ **不存在 —— 本模块补上** |

另外查明：方案里提到的 4 个"线索来源"属性
（`_react_exhausted_params` / `_chain_hints` / `_business_logic_hints` / `_waf_blocks`）
**在项目里不存在为实例属性**（2026-12-01 P2-3① 更新：`_waf_blocks` 死分支已接真——
phases_executor._ai_reshuffle_engines 现按 `context.review_clues` 中 `type=="waf_block"` 线索计数取值，
与 handoff 消费同一真实信号桶；其余三个仍不存在，不虚构）。
本模块**不虚构这些属性**，而是直接消费**真实存在**的两个源：
`findings` 的 verdict 分级 + `context.review_clues`（WAF 线索已在其中）。

另登记（2026-12-01 P2-3③）：phases_executor._execute_task 对 phase-2 三任务类型
（`stateful_flow` / `multi_identity_compare` / `openapi_spec_check`）的 skip 分支为
**无生产者的设计预留**（全仓唯一命中点），已改为显式 warning 登记，不删除。

设计原则
--------
1. **自解释**：外部 AI 不必读本项目代码就能明白"发生了什么、为什么判不了、下一步能做什么"；
2. **可回指**：每条有稳定 `item_id`，外部结论可按 id 对应回来；
3. **只搬运事实、不臆造结论**：原样带出已有证据字段，不替外部 AI 下判断；
4. **有上限**：包体要能整篇贴给外部 AI —— 超限按优先级截断并**如实标注**（不静默丢）；
5. **fail-open**：任何异常都返回空结构，绝不影响报告落盘。
"""
from __future__ import annotations

import json
import secrets
import time
from pathlib import Path
from typing import Dict, List

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings

__all__ = ["build_handoff_document", "write_handoff", "collect_handoff_items"]

_PRIORITY_RANK = {"high": 0, "medium": 1, "low": 2}
_HIGH_VALUE_SEV = ("Critical", "High")

ALLOWED_STEP_TYPES = ("login", "http_request", "wait", "expect")


def _sev_priority(sev: str) -> str:
    return "high" if str(sev or "").strip().capitalize() in _HIGH_VALUE_SEV else "medium"


def _reason_for_finding(f: Dict) -> str:
    """把 verdict 映射成"为什么判不了"的原因码（外部 AI 据此理解缺口性质）。"""
    v = str(f.get("verdict") or "")
    if v == "likely":
        return "low_confidence"
    if v == "suspicious":
        return "unverified"
    return "other"


def _finding_item(f: Dict, idx: int) -> Dict:
    """把一条 finding 转成交付项（**只搬运原有字段，不新增判断**）。"""
    _type = str(f.get("type") or "")
    _url = str(f.get("url") or "")
    _param = str(f.get("parameter") or "")
    _sev = str(f.get("severity") or "")
    _conf = f.get("confidence")
    _verdict = str(f.get("verdict") or "")
    return {
        "item_id": f"ho-item-{idx:03d}",
        "kind": "finding",
        "reason": _reason_for_finding(f),
        "priority": _sev_priority(_sev),
        "what_happened": {
            "summary": f"{_type} @ {_url}" + (f"（参数 {_param}）" if _param else ""),
            "severity": _sev,
            "verdict": _verdict,
            "confidence": _conf,
            "why_cant_auto_verify": (
                "该发现的验证结果为「待人工复核」（证据强度不足以自动确认为漏洞），"
                "需要结合业务语义或额外权限判断其真实性。"
                if _verdict in ("likely", "suspicious")
                else "自动验证未给出确定结论。"
            ),
            "chain_potential": f.get("chain_info") or f.get("kill_chain") or "",
        },
        "evidence": {
            "url": _url,
            "method": f.get("method") or "",
            "parameter": _param,
            "payload": f.get("payload") or "",
            "evidence": str(f.get("evidence") or "")[:1200],
            "curl": f.get("curl_command") or "",
            "engine": f.get("engine") or f.get("bundle_engine") or "",
        },
        "suggested_next_steps": _generic_steps(f),
    }


def _clue_item(c: Dict, idx: int) -> Dict:
    """把一条 `review_clues` 线索转成交付项。"""
    _ai = c.get("ai_analysis") or {}
    return {
        "item_id": f"ho-item-{idx:03d}",
        "kind": "clue",
        "reason": str(c.get("type") or "clue"),
        "priority": str(c.get("priority") or "medium"),
        "what_happened": {
            "summary": f"{c.get('type')} @ {c.get('url')}",
            "why_cant_auto_verify": "该线索由扫描过程自动记录（未能自动确认为漏洞），需要人工或更强推理判断。",
            "suggestion": str(c.get("suggestion") or ""),
        },
        "evidence": {
            "url": str(c.get("url") or ""),
            "params": c.get("params") or {},
            "evidence": str(c.get("evidence") or "")[:1200],
            "raw": c.get("raw") or {},
        },
        "suggested_next_steps": (
            list(_ai.get("test_steps") or []) or _generic_steps({})
        ),
    }


def _generic_steps(f: Dict) -> List[str]:
    """通用下一步建议（保守、模板化，**不臆造具体利用**）。

    明确写成"建议"而非"结论" —— 最终判断权在外部 AI / 人。
    """
    steps = [
        "查看该 URL 在浏览器中的实际渲染结果，确认是否存在可利用的语义（如脚本执行、越权数据）。",
        "用已持有的账号（如有）以不同权限复现同一请求，对比响应差异。",
    ]
    if f.get("parameter"):
        steps.append(f"针对参数 `{f.get('parameter')}` 手工构造更精确的载荷并观察响应差异。")
    steps.append("若需要带外回连，请使用可用的 OOB 通道（详见移交包 exec 提示）。")
    return steps


def collect_handoff_items(orch) -> List[Dict]:
    """从 orchestrator 收集所有"判不了"的情况，返回交付项列表（未截断）。

    两个**真实存在**的数据源：
      ① `orch.findings` 中 `verdict ∈ {likely, suspicious}` 的发现；
      ② `orch.context.review_clues`（`add_review_clue` 收集的线索，WAF 拦截线索也在其中）。
    已 `confirm` 的发现**不进包**（它们已确定，不需要外部判断）。
    """
    items: List[Dict] = []
    try:
        for f in (getattr(orch, "findings", None) or []):
            if not isinstance(f, dict):
                continue
            if str(f.get("verdict") or "") in ("likely", "suspicious"):
                items.append(_finding_item(f, len(items) + 1))
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"[handoff] 收集 findings 失败: {exc}")
    try:
        _ctx = getattr(orch, "context", None)
        for c in (list(getattr(_ctx, "review_clues", None) or []) if _ctx else []):
            if isinstance(c, dict):
                items.append(_clue_item(c, len(items) + 1))
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"[handoff] 收集 review_clues 失败: {exc}")
    items.sort(key=lambda x: (_PRIORITY_RANK.get(str(x.get("priority")), 9), str(x.get("item_id"))))
    return items


def build_handoff_document(orch) -> Dict:
    """构造移交包文档（含给外部 AI 的说明与期望回传格式）。fail-open 返回空结构。"""
    base = {
        "handoff_id": f"ho-{time.strftime('%Y%m%d')}-{secrets.token_hex(2)}",
        "target": str(getattr(orch, "target", "") or ""),
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "scan_profile": str(getattr(orch, "scan_profile_name", "") or ""),
        "summary": {"total": 0, "by_reason": {}, "by_priority": {}, "truncated": 0},
        "items": [],
    }
    try:
        items = collect_handoff_items(orch)
    except Exception:  # noqa: BLE001
        return base
    if not items:
        return base

    try:
        try:
            cap = int(settings.handoff_max_clues or 30)
        except (TypeError, ValueError):
            cap = 30
        truncated = 0
        if cap > 0 and len(items) > cap:
            truncated = len(items) - cap
            items = items[:cap]

        by_reason: Dict[str, int] = {}
        by_priority: Dict[str, int] = {}
        for it in items:
            by_reason[str(it.get("reason"))] = by_reason.get(str(it.get("reason")), 0) + 1
            by_priority[str(it.get("priority"))] = by_priority.get(str(it.get("priority")), 0) + 1

        base["items"] = items
        base["summary"] = {
            "total": len(items),
            "by_reason": by_reason,
            "by_priority": by_priority,
            # Mark the truncated number truthfully - never silently discard (otherwise external AI might think 'that's all').
            "truncated": truncated,
        }
        base["for_external_ai"] = {
            "instruction": (
                "下面是本次扫描中**扫描器无法自动确认**的可疑情况（已确认的漏洞不在其中）。"
                "请对每一条判断：① 是否值得继续深挖（给出理由）；② 若值得，给出**具体可执行步骤**"
                "（curl 或等价描述）。只基于给出的证据推理，**不要臆造**未观测到的端点、账号或凭据；"
                "信息不足时明确说「不足以判断」而不是猜测。"
            ),
            "reply_format": {
                "items": [{
                    "item_id": "对应上面的 item_id",
                    "worth_pursuing": True,
                    "reason": "判断理由",
                    "steps": [{"type": "http_request", "curl": "curl -s '...'"}],
                }]
            },
            "allowed_step_types": list(ALLOWED_STEP_TYPES),
            "how_to_run_steps": (
                "把回传内容保存为 JSON 后执行 `vulnclaw scan --replay <file.json>`。"
                "重放只接受上述白名单步骤类型，且请求目标必须落在本次扫描的目标域内。"
            ),
        }
    except Exception:  # noqa: BLE001
        logger.debug("[handoff] 组装文档失败（返回已收集部分）")
    return base


def write_handoff(orch, out_dir: str = "") -> str:
    """把移交包写入磁盘，返回文件路径（失败返回空串，绝不影响扫描收尾）。

    ⚠️ **未接线（2026-10-04 复核；team-lead 拍板不接线）**：本函数是移交包的**唯一
    产出方**，但**全仓零调用点**（除自身 def 与 `__all__` 外，只有 tests 直接调
    `build_handoff_document`/`collect_handoff_items`）⇒ **扫描流程从不会产出移交包**。
    唯一读 `settings.handoff_enabled` 的地方就是下面第一行（死配置：设什么都不生效）；
    `cli.py scan --handoff` 同样零读取、传了不触发导出。

    **为何不接线**：移交包"何时生成"（扫描收尾？每次扫描？仅失败时？）是**行为决策**，
    不该由审计方单方面定。与 `PHASE_TIMEOUT_FALLBACK_S` 同类——**功能从未接过**，
    不是被移除。接线前请勿把 `--handoff` / `HANDOFF_ENABLED` 当功能开关依赖。
    """
    if not settings.handoff_enabled:
        logger.debug("[handoff] 开关关闭，跳过")
        return ""
    try:
        doc = build_handoff_document(orch)
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"[handoff] 构造失败: {exc}")
        return ""
    if not doc.get("items"):
        logger.debug("[handoff] 无待移交项（全部已确认或无线索）")
        return ""
    try:
        d = Path(out_dir) if out_dir else Path("_runtime_cache") / "handoffs"
        d.mkdir(parents=True, exist_ok=True)
        _safe = str(doc.get("target") or "target").replace("https://", "").replace("http://", "")
        _safe = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in _safe)[:60] or "target"
        p = d / f"handoff_{_safe}_{doc['handoff_id']}.json"
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2, ensure_ascii=False)
        logger.info(
            f"   📤 [handoff] 移交包已落盘: {p}（{doc['summary']['total']} 条待分析"
            + (f"，另 {doc['summary']['truncated']} 条因超限未纳入" if doc["summary"].get("truncated") else "")
            + "）"
        )
        return str(p)
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"[handoff] 落盘失败: {exc}")
        return ""
