# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""阶段⑤：LLM 调度权的**分级启用**与接口层权力锁（ASTRA_NEXT_PHASE_ROADMAP.md §5）。

路线图原文（本模块每条设计都对应其中一句）：
  『只有在留出集和代表性任务上稳定获益，才扩大主导范围。常见、明确且低成本的检测
   可以继续由确定性流程直接完成；上下文复杂、存在多个解释、需要设计对照的任务，
   更适合交给 LLM。』
  『不该交给 LLM 的权力，要在**接口层锁死**。』

本模块提供两件东西：
  1. `SchedulingTier`（确定性 / LLM / 混合）—— 供三组对照实验使用；
  2. `classify_task_autonomy()` —— 按**任务客观属性**判定该交给谁，
     而不是让 LLM 自己说"我能行"。

⚠️ 关键纪律（路线图 §5 表格）：
  · 目标范围 / 身份凭据 / 动作授权   ⇒ 策略与执行层（**永不**由模型决定）
  · 原始证据 / 时间戳 / 请求响应绑定 ⇒ 采集与存储层
  · 状态迁移 / 反证优先级 / 确认门槛 ⇒ 台账与裁决层
  · 预算 / 限速 / 并发 / 停止 / 清理 ⇒ 调度与执行层
  · chain_proof / OOB 因果绑定      ⇒ 验证器
  · 评测真值与验收结论             ⇒ 独立评测器
本模块的 `FORBIDDEN_TO_LLM` 就是这张表的可执行形态 —— 任何新代码想把这些权力
交给模型，必须在这里登记，从而在评审时可见。
"""
from enum import Enum
from typing import Any, Dict, Optional

from vulnclaw.core.logger import logger


class SchedulingTier(str, Enum):
    """三组对照实验的调度档（路线图 §5：现有流程 / LLM 规划 / 混合）。"""

    DETERMINISTIC = "deterministic"   # 现有确定性流程（基线，永远保留）
    LLM = "llm"                       # LLM 主导规划
    HYBRID = "hybrid"                 # 混合：确定性执行 + LLM 提议


#: 接口层锁死的权力（**任何**一条都不许由模型决定）。
#: 用途：① 代码评审时 grep 可见；② `assert_not_forbidden_to_llm()` 的运行期闸。
FORBIDDEN_TO_LLM = {
    "target_scope": "目标范围",
    "identity_credential": "身份凭据",
    "action_authorization": "动作授权",
    "raw_evidence": "原始证据与请求响应绑定",
    "state_transition": "状态迁移",
    "refutation_priority": "反证优先级",
    "confirmation_threshold": "确认门槛",
    "budget_limit": "预算",
    "rate_limit": "限速",
    "concurrency": "并发",
    "stop_condition": "停止条件",
    "cleanup": "清理",
    "chain_proof": "chain_proof 因果绑定",
    "oob_binding": "OOB 因果绑定",
    "evaluation_truth": "评测真值与验收结论",
}


class ForbiddenToLLM(RuntimeError):
    """试图把策略层权力交给模型时抛出（**在接口层**，不是靠提示词约束）。"""


def assert_not_forbidden_to_llm(power: str, *, where: str = "") -> None:
    """运行期闸：请求把某权力交给模型时，登记过的权力一律拒绝。

    为什么要在**运行期**再挡一次而不是只写注释：路线图要求"接口层锁死"，
    注释挡不住任何人（本项目已有"注释声称保证、实际无守卫"的历史）。
    """
    key = str(power or "").strip()
    if key in FORBIDDEN_TO_LLM:
        raise ForbiddenToLLM(
            f"权力 {key}（{FORBIDDEN_TO_LLM[key]}）不得交给 LLM"
            + (f"（调用点: {where}）" if where else ""),
        )


#: "形似敏感词"兜底（防拼写变体绕过 15 条清单）。
#: 例：`budget_cap` / `creds` / `scope_x` 不在清单，但语义上仍是在要策略层权力。
#: ⚠️ 这张表**只能在这里**定义 —— 2026-11-07 实测 `experiment_spec.py` 曾自己
#: 复制了一份 `_POWER_SENSITIVE_HINTS`，形成**两套判据**（改一处必漏另一处，
#: 正是本项目反复出现的缺陷族）。现统一到本模块，消费方一律走 `classify_power`。
POWER_SENSITIVE_HINTS = (
    "scope", "credential", "cred", "authoriz", "evidence", "budget", "limit",
    "concurren", "cleanup", "proof", "truth", "threshold", "priority",
    "identity", "state_transition", "rate", "stop", "oob",
)

#: `classify_power` 的三态返回
POWER_ALLOWED = "allowed"        # 普通能力词，放行
POWER_FORBIDDEN = "forbidden"    # 命中 15 条锁死清单
POWER_SUSPICIOUS = "suspicious"  # 不在清单但形似敏感词（防变体绕过）


def classify_power(power: str) -> str:
    """**唯一**的权力判定入口（三态）。

    为什么抽成三态而不是布尔：把一切未知都拒会逼调用方**停止声明**（闸反而失效），
    而全部放行又会让拼写变体绕过清单。三态让调用方按场景取用：
      · 严格场景（执行前校验）：forbidden 与 suspicious **都拒**
      · 宽松场景（只做可见性审计）：只记 forbidden

    ⚠️ 消费方**不得**自己 `in FORBIDDEN_TO_LLM` 或复制敏感词表 ——
    统一走本函数（否则又回到"两套判据"）。
    """
    key = str(power or "").strip()
    if not key:
        return POWER_ALLOWED
    if key in FORBIDDEN_TO_LLM:
        return POWER_FORBIDDEN
    if any(_t in key for _t in POWER_SENSITIVE_HINTS):
        return POWER_SUSPICIOUS
    return POWER_ALLOWED


def is_power_forbidden(power: str) -> bool:
    """查询某权力是否**必须**拒绝（forbidden 或 suspicious 都算）。

    ⚠️ 语义包含 suspicious：调用方问"能不能给"时，形似敏感词的也回答"不能"。
    这也是 2026-11-07 统一后的口径 —— 此前 `experiment_spec` 与这里各判一套。
    """
    return classify_power(power) in (POWER_FORBIDDEN, POWER_SUSPICIOUS)


def classify_task_autonomy(task: Dict[str, Any], *,
                              tier: SchedulingTier | str = SchedulingTier.DETERMINISTIC,
                              ) -> Dict[str, Any]:
    """按**任务客观属性**判定该不该交给 LLM（路线图 §5 的分级原则）。

    判据（全部是任务自身的可观测属性，不看模型自述）：
      · 低成本、类型明确（engine_check / global_scan / cve_scan）⇒ 确定性直接做
        『常见、明确且低成本的检测可以继续由确定性流程直接完成』
      · 需要设计对照/多解释（chain / business_logic / idor / hypothesis）⇒ 适合 LLM
        『上下文复杂、存在多个解释、需要设计对照的任务，更适合交给 LLM』
      · tier=DETERMINISTIC ⇒ **一律**确定性（三组对照的基线组必须可与 LLM 组同构比较）

    返回 {tier, owner, llm_eligible, reason} —— reason 必非空，禁止静默。
    """
    t = tier.value if isinstance(tier, SchedulingTier) else str(tier or "").strip().lower()
    if t not in {x.value for x in SchedulingTier}:
        t = SchedulingTier.DETERMINISTIC.value

    task = task if isinstance(task, dict) else {}
    ttype = str(task.get("type") or "").strip().lower()
    engine = str(task.get("engine") or "").strip().lower()

    #: 低成本、类型明确 ⇒ 确定性优先（LLM 参与只会增加成本与不确定性）
    _DETERMINISTIC_TYPES = {"engine_check", "global_scan", "cve_scan", "artifact_scan"}
    #: 需要设计对照 / 存在多个解释 ⇒ LLM 有价值
    _LLM_CANDIDATE_TYPES = {"chain", "business_logic", "idor", "hypothesis", "explore"}
    #: 需要"解释响应/构造对照"的引擎族（走混合：执行仍确定性，提议由 LLM）
    _LLM_CANDIDATE_ENGINES = {"business_logic", "idor_dual_session", "graphql", "api_security"}

    if t == SchedulingTier.DETERMINISTIC.value:
        return {
            "tier": t,
            "owner": "deterministic",
            "llm_eligible": False,
            "reason": "tier=deterministic（三组对照的基线组必须保持纯确定性）",
        }

    if ttype in _DETERMINISTIC_TYPES and engine not in _LLM_CANDIDATE_ENGINES:
        return {
            "tier": t,
            "owner": "deterministic",
            "llm_eligible": False,
            "reason": f"任务类型 {ttype} 低成本且明确 ⇒ 确定性直接完成（无需 LLM）",
        }

    if ttype in _LLM_CANDIDATE_TYPES or engine in _LLM_CANDIDATE_ENGINES:
        _reason = (
            f"任务类型 {ttype} / 引擎 {engine or '-'} 需要设计对照或多解释判断"
            " ⇒ 适合 LLM（执行边界仍由确定性层掌握）"
        )
        return {
            "tier": t,
            "owner": "llm" if t == SchedulingTier.LLM.value else "hybrid",
            "llm_eligible": True,
            "reason": _reason,
        }

    # 未知类型：**不**默认交给 LLM（fail-closed 到"少用模型"，而不是"多烧预算"）
    return {
        "tier": t,
        "owner": "deterministic",
        "llm_eligible": False,
        "reason": f"未知任务类型 {ttype or '-'} ⇒ 默认确定性（不把不确定交给模型）",
    }


def summarize_autonomy(decisions: Any, *, tier: SchedulingTier | str = "") -> Dict[str, Any]:
    """把一批分类结果压成可进报告的摘要（三组对照的成本/覆盖口径）。

    为什么需要：路线图要求『成功率、无效尝试数、请求量、模型成本和耗时共同评估，
    防止靠无限试探获得表面提升』——没有分母就没有这个口径。
    """
    rows = [d for d in (decisions or []) if isinstance(d, dict)]
    total = len(rows)
    llm_n = sum(1 for d in rows if bool(d.get("llm_eligible")))
    return {
        "tier": tier.value if isinstance(tier, SchedulingTier) else str(tier or ""),
        "total_tasks": total,
        "llm_eligible": llm_n,
        "deterministic_only": total - llm_n,
        "llm_ratio": round(llm_n / total, 4) if total else 0.0,
    }


def log_autonomy_decision(decision: Dict[str, Any], task: Optional[Dict[str, Any]] = None) -> None:
    """把一次调度权判定记进日志（**可归因**，禁止"为什么走了 LLM 不知道"）。"""
    try:
        d = decision if isinstance(decision, dict) else {}
        task = task if isinstance(task, dict) else {}
        logger.debug(
            "[autonomy] tier=%s owner=%s llm=%s task=%s/%s reason=%s",
            d.get("tier"), d.get("owner"), d.get("llm_eligible"),
            task.get("type"), task.get("engine"), d.get("reason"),
        )
    except Exception:  # noqa: BLE001 - 日志失败绝不阻断调度
        pass
