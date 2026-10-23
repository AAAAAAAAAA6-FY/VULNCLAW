
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""自适应动作选择（Adaptive Action Selection）—— astra 路线图第 ⑤ 步。

Astra 原话（逐字引用，本模块的验收口径全在这里）
--------------------------------------------------
    "**Fifth, introduce adaptive action selection behind the existing budget controls.**
     Let the reasoning agent propose the next action and its **expected discriminating
     result**. The orchestrator **checks scope, prerequisites, side effects, and cost**;
     executes; then **records the result against that prediction**.
     Begin with **simple policies**: select actions likely to **distinguish the leading
     explanations**, **resolve a blocking prerequisite**, or **close a case**.
     **A learned policy is unnecessary initially.**
     Compare this with fixed variants on matched cases... **The adaptive claim fails if
     gains disappear after controlling for extra requests, extra credentials, or extra
     human intervention.**"

存在理由（现状的缺口）
----------------------
当前链路是「**固定变体表 + 固定硬预算**」（例如 WAF 绕过 8 次请求 / 15s 硬上限）：
一律按表跑完，**没有反馈回路**。后果有两个，且都在指标上看得见：

  1. **不知道哪一步在推进**。跑完 8 个变体、命中 1 个，与跑 3 个、命中 1 个，
     记录里长得一样 —— 没有"这次动作是为了判别什么"的字段，事后无法归因。
  2. **白耗无法识别**。固定表里那些"永远 inconclusive 的变体"照样吃掉请求额度，
     把 requests_per_hit 抬高，却拿不出任何判别价值。

本模块把 astra 那段话拆成五个可运行的东西：
  - `ActionProposal`          —— 动作 + **可证伪预测**（预测必须是可观测的成功条件）。
  - `validate_proposal`        —— orchestrator 的四道闸：scope / prerequisites / side effects / cost。
  - `record_outcome`           —— **对照预测记账**（append-only JSONL）。
  - `proposal_effectiveness`   —— 聚合出 prediction_accuracy 与 **requests_per_hit**，
    也就是 astra 的控制变量对照口径（"收益是否只是靠多花请求堆出来的"）。
  - `suggest_actions`          —— 三条**简单策略**（不是学习策略，见下）。

四条设计红线（违反即失去工具价值）
----------------------------------
1. **不引入任何机器学习**（astra: "A learned policy is unnecessary initially."）。
   本模块只 import 标准库 + 路径单源 `vulnclaw.paths`：没有 sklearn / numpy / torch，
   没有权重、没有训练、没有"根据历史自动调参"。`suggest_actions` 全部是**写死的
   确定性打分**（每一档在 `_score_proposal` 里带注释解释因子）。将来的"学习策略"若要
   接进来，应当是**替换 suggest_actions 的调用方**，而不是把训练塞进本模块。
2. **绝不因为"预测说会 hit"就记 hit**。`record_outcome` 的判定**只读 actual_result**；
   `expected_discriminating_result` 只用来和**实际观测到的**判别结果做比对。
   任何字段缺失 / 类型不对 / 无法判定 ⇒ `"inconclusive"`（**绝不猜 hit** —— 猜 hit 会
   把 prediction_accuracy 做成自证指标，正是 astra 要防的失败模式）。
3. **不读 settings**（预算 / 范围 / 成本上限一律由**调用方按参数传入**）。
   理由有二：(a) 避免"死配置"守卫（声明了没人读的配置项会被 tests/test_core_imports.py 抓）；
   (b) 预算是**每次扫描的局部量**，不是全局配置 —— 从全局读会让"剩余预算"永远是初值。
4. **四个公开函数全 fail-open**：一切异常吞掉并返回**空但结构完整**的结果。
   记账链路的异常绝不允许打断扫描主流程，也不允许让"聚合失败"看起来像"零动作"。
   （注意：fail-open 指**异常**路径；**校验失败**是业务结论，必须如实返回 ok=False。）

落地形态
--------
- 动作提案：内存对象（不落盘；astra 只要求"记账"落盘）。
- 记账：**append-only JSONL**，默认 `_runtime_cache/audit/action_outcomes.jsonl`，
  与 policy_ledger / adjudications 同目录（`path` 可注入，测试用 tmp_path）。
- 同一 action_id 重复记账**全部保留**（重跑一次就是一条新观测；覆盖写等于抹掉历史）。
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from vulnclaw.paths import RUNTIME_DIR

__all__ = [
    "ACTION_KINDS",
    "PREDICTION_OUTCOMES",
    "SIDE_EFFECT_LEVELS",
    "DESTRUCTIVE_SIDE_EFFECTS",
    "DEFAULT_ACTION_OUTCOMES_PATH",
    "ActionProposal",
    "validate_proposal",
    "record_outcome",
    "proposal_effectiveness",
    "suggest_actions",
]

#: 动作类别 —— astra 点名的三种"简单策略"，**刻意不含 ML**。
#:   distinguish_explanation —— 挑能**判别领先解释**的动作（信息增益最大的一类）。
#:   resolve_prerequisite    —— 挑能**解开阻塞性前置条件**的动作（解锁下游一切动作）。
#:   close_case              —— 证据已足够 ⇒ **收尾**（信息增益最低，但成本也最低）。
ACTION_KINDS: Tuple[str, ...] = (
    "distinguish_explanation",
    "resolve_prerequisite",
    "close_case",
)

#: 预测结果与实际结果的对照枚举（记账的取值域，恒有这四项）。
#:   not_executed 是**显式**的一档：动作被四道闸拦下 ⇒ 没有观测 ⇒ 不能算 miss，
#:   否则"闸拦得多"会被误读成"预测得差"。
PREDICTION_OUTCOMES: Tuple[str, ...] = ("hit", "miss", "inconclusive", "not_executed")

#: 副作用等级（orchestrator 第三道闸的取值域）。未知等级 ⇒ **拒绝**（fail-closed）。
SIDE_EFFECT_LEVELS: Tuple[str, ...] = ("read", "write", "destructive")

#: 默认拒的副作用等级。`validate_proposal` 只有拿到显式 `allow_destructive=True`
#: 才放行 —— "写"可以接受，"破坏性"必须由人/上层显式承担。
DESTRUCTIVE_SIDE_EFFECTS: Tuple[str, ...] = ("destructive",)

#: 默认落盘：与 policy_ledger / adjudications 同目录（_runtime_cache/audit/）。
DEFAULT_ACTION_OUTCOMES_PATH: Path = RUNTIME_DIR / "audit" / "action_outcomes.jsonl"

#: 成本比较的浮点容差：cost_estimate 与预算**相等**时应放行（避免 0.1+0.2 的浮点噪声
#: 把"刚好够"判成"超支"）。
_COST_EPS: float = 1e-9


# ============================================================
# 内部工具（全部 fail-open）
# ============================================================

def _safe_str(value: Any) -> str:
    """把任意值搬成**去空白文本**；无法搬运 ⇒ ""（视为缺失）。"""
    try:
        if value is None or isinstance(value, bool):
            return ""
        if isinstance(value, str):
            return value.strip()
        if isinstance(value, (int, float)):
            return str(value)
        return str(value).strip()
    except Exception:  # noqa: BLE001 - T15: 搬运层异常不得上传
        return ""


def _safe_float(value: Any, default: float = 0.0) -> float:
    """尽力搬成 float；缺失 / 非法 / 布尔 ⇒ default（**绝不猜**成非零成本）。"""
    try:
        if value is None or isinstance(value, bool):
            return default
        out = float(value)
        if out != out or out in (float("inf"), float("-inf")):  # NaN / inf
            return default
        return out
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return default


def _strict_bool(value: Any) -> Optional[bool]:
    """**只**接受真正的 bool（键存在且是 bool）。

    这是"绝不猜 hit"的关键：`prerequisite_resolved` 缺失 / None / 字符串 `"yes"`
    一律返回 None ⇒ 调用方记 `inconclusive`。宽松解析（如 `bool("false") == True`）
    是这一类指标最常见的自证来源。
    """
    if isinstance(value, bool):
        return value
    return None


def _norm_text(value: Any) -> str:
    """预测 / 观测文本的归一：去首尾、折叠内部空白、casefold。

    只做**无损归一**（大小写、空白），不做事后同义改写 —— 否则"预测 A、观测 B"会被
    模糊匹配成 hit，正是 astra 要防的"记账失真"。
    """
    try:
        return " ".join(_safe_str(value).split()).casefold()
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return ""


def _target_path(path: Any) -> Path:
    if path is None:
        return Path(DEFAULT_ACTION_OUTCOMES_PATH)
    return Path(path)


def _jsonable(value: Any) -> Any:
    """把值转成可 json.dumps 的形态（不可序列化的对象 ⇒ 其 str 形态）。"""
    try:
        json.dumps(value, ensure_ascii=False, default=str)
        return value
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return _safe_str(value)


def _prop_get(proposal: Any, field: str, default: Any = "") -> Any:
    """同时接受 ActionProposal **与 dict**（记账调用方可能刚从 JSON 反序列化回来）。"""
    try:
        if isinstance(proposal, dict):
            return proposal.get(field, default)
        return getattr(proposal, field, default)
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return default


def _first_value(case: Any, keys: Sequence[str]) -> Any:
    """按顺序取第一个"有内容"的字段（顺序即优先级）。"""
    try:
        if not isinstance(case, dict):
            return None
        for key in keys:
            if key in case and case.get(key) not in (None, "", [], {}, ()):
                return case.get(key)
        return None
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return None


def _as_sequence(value: Any) -> List[Any]:
    """把 list/tuple/set/dict 统一成 list；标量 ⇒ 单元素列表；空 ⇒ []。"""
    try:
        if value is None:
            return []
        if isinstance(value, (str, bytes)):
            return [] if not value else [value]
        if isinstance(value, (list, tuple, set)):
            return list(value)
        if isinstance(value, dict):
            return list(value.keys())
        return [value]
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return []


# ============================================================
# 1) 动作提案（动作 + 可证伪预测）
# ============================================================

class ActionProposal:
    """一个待执行动作 + 它对"能判别什么"的**可证伪预测**。

    关键（astra）：预测必须是**可观测的成功条件**，否则无法"对照预测记账"。
    ⇒ `expected_discriminating_result` 不是"我希望能拿到 shell"这种愿望，而是
    "若解释 A 为真，则 id=1' 应返回 500/语法错误；若解释 B 为真，则应返回 200"
    这种**可被响应直接否证**的条件。空预测 ⇒ 记账只能记 inconclusive（见 record_outcome）。

    参数：
      action_id                    动作唯一标识（记账的关联键；可跨重跑复用）。
      kind                         必须是 ACTION_KINDS 之一（否则记账记 inconclusive）。
      target                       动作作用于谁（URL / 主机 / 资产 id，占位亦可）。
      params                       动作参数（payload / header / 变体名 …），只搬运不解释。
      explanation_id               该动作意图判别/服务的领先解释 id。
      expected_discriminating_result  **可观测**的预期判别结果（判 hit 的唯一依据）。
      resolves_prerequisite_for    被解锁的下游动作/阶段（resolve_prerequisite 用）。
      cost_estimate                预估成本（请求数 / 凭证 / 人工介入的综合量纲，由调用方定义）。
    """

    def __init__(self, action_id, kind, *, target="", params=None, explanation_id="",
                 expected_discriminating_result="", resolves_prerequisite_for="",
                 cost_estimate=0.0):
        # 构造器同样 fail-open：任何搬运失败都不抛，只是字段退化为默认值。
        try:
            self.action_id = _safe_str(action_id)
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            self.action_id = ""
        try:
            self.kind = _safe_str(kind)
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            self.kind = ""
        self.target = _safe_str(target)
        try:
            self.params: Dict[str, Any] = dict(params) if params is not None else {}
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            self.params = {}
        self.explanation_id = _safe_str(explanation_id)
        self.expected_discriminating_result = _safe_str(expected_discriminating_result)
        self.resolves_prerequisite_for = _safe_str(resolves_prerequisite_for)
        self.cost_estimate = _safe_float(cost_estimate, 0.0)
        # 以下两项由 suggest_actions 打分时写入（排序依据；手工构造的提案留默认值）。
        self.info_gain = 0.0    #: 预期信息增益（写死的确定性打分，见 _score_proposal）
        self.priority = 0.0     #: 排序键 = info_gain / max(cost_estimate, 成本下限)

    @property
    def kind_valid(self) -> bool:
        """kind 是否在 ACTION_KINDS 内（不合法只影响记账判定，不在构造时抛）。"""
        return self.kind in ACTION_KINDS

    def to_dict(self) -> Dict[str, Any]:
        """快照（记账 / 日志用）。fail-open：异常返回最小可用字典。"""
        try:
            return {
                "action_id": self.action_id,
                "kind": self.kind,
                "target": self.target,
                "params": _jsonable(dict(self.params)),
                "explanation_id": self.explanation_id,
                "expected_discriminating_result": self.expected_discriminating_result,
                "resolves_prerequisite_for": self.resolves_prerequisite_for,
                "cost_estimate": self.cost_estimate,
                "info_gain": self.info_gain,
                "priority": self.priority,
            }
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return {"action_id": "", "kind": "", "target": "", "params": {},
                    "explanation_id": "", "expected_discriminating_result": "",
                    "resolves_prerequisite_for": "", "cost_estimate": 0.0,
                    "info_gain": 0.0, "priority": 0.0}

    def __repr__(self) -> str:
        try:
            return ("<ActionProposal %r kind=%r target=%r cost=%s prio=%.4f>"
                    % (self.action_id, self.kind, self.target, self.cost_estimate, self.priority))
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return "<ActionProposal ?>"


# ============================================================
# 2) orchestrator 四道闸
# ============================================================

def validate_proposal(proposal, *, scope_ok=None, prerequisites_met=None,
                      side_effect_level="read", budget_remaining=None,
                      max_cost=None, allow_destructive=False) -> dict:
    """orchestrator 侧的四道检查（astra 逐条要求）：scope / prerequisites / side effects / cost。

    返回 `{"ok": bool, "blocked_by": str, "reason": str, ...}`
      - `scope_ok=False` ⇒ blocked_by="scope"
      - `prerequisites_met=False` ⇒ blocked_by="prerequisites"
      - `side_effect_level` 为 "destructive" ⇒ blocked_by="side_effects"（**默认拒**，
        除非显式 `allow_destructive=True`）
      - `cost_estimate > budget_remaining` 或 `> max_cost` ⇒ blocked_by="cost"
      **任何一道不过 ⇒ 不执行**（fail-closed）。

    关于 None 的口径（**这里是 fail-closed，不是"未声明即放行"**）：
      `scope_ok=None` / `prerequisites_met=None` 表示**调用方没有做该项核验**。
      没核验 ≠ 通过 ⇒ 拒绝，blocked_by 分别为 "scope" / "prerequisites"，
      reason 为 `*_not_verified`（与 False 的 `*_denied` 区分，便于上层定位是
      "核验失败"还是"忘了核验"）。调用方**必须显式断言 True** 才能过闸。
      成本端的 `budget_remaining=None` / `max_cost=None` 是"未设该上限"，
      属于**约束缺失而非核验缺失**，故不阻断（成本项本身仍记录在 checks 里）。
      未知的 `side_effect_level` 同样拒绝（fail-closed：不认识的等级不能当读操作）。

    返回额外字段（供审计与测试定位，不影响 ok 语义）：
      checks                四道闸的逐项结论（True = 过）。
      action_id / kind      提案身份（提案异常时为 ""）。
      cost_estimate         实际参与比较的成本值。
      allow_destructive     本次是否显式放行破坏性副作用。
    """
    result: Dict[str, Any] = {
        "ok": False,
        "blocked_by": "",
        "reason": "",
        "checks": {"scope": False, "prerequisites": False, "side_effects": False, "cost": False},
        "action_id": "",
        "kind": "",
        "cost_estimate": 0.0,
        "side_effect_level": _safe_str(side_effect_level),
        "allow_destructive": bool(allow_destructive),
    }
    try:
        result["action_id"] = _safe_str(_prop_get(proposal, "action_id", ""))
        result["kind"] = _safe_str(_prop_get(proposal, "kind", ""))
        cost = _safe_float(_prop_get(proposal, "cost_estimate", 0.0), 0.0)
        result["cost_estimate"] = cost

        # ---- 闸 1：scope（范围。未核验 ⇒ 拒） ----
        if scope_ok is not True:
            result["blocked_by"] = "scope"
            result["reason"] = "scope_not_verified" if scope_ok is None else "scope_denied"
            return result
        result["checks"]["scope"] = True

        # ---- 闸 2：prerequisites（前置条件。未核验 ⇒ 拒） ----
        if prerequisites_met is not True:
            result["blocked_by"] = "prerequisites"
            result["reason"] = ("prerequisites_not_verified" if prerequisites_met is None
                                else "prerequisites_unmet")
            return result
        result["checks"]["prerequisites"] = True

        # ---- 闸 3：side effects（副作用。破坏性默认拒；未知等级也拒） ----
        level = _safe_str(side_effect_level).lower()
        if level not in SIDE_EFFECT_LEVELS:
            result["blocked_by"] = "side_effects"
            result["reason"] = "unknown_side_effect_level"
            return result
        if level in DESTRUCTIVE_SIDE_EFFECTS and not allow_destructive:
            result["blocked_by"] = "side_effects"
            result["reason"] = "destructive_side_effect_denied"
            return result
        result["checks"]["side_effects"] = True

        # ---- 闸 4：cost（成本。超出任一上限 ⇒ 拒；相等放行，见 _COST_EPS） ----
        budget = None if budget_remaining is None else _safe_float(budget_remaining, 0.0)
        ceiling = None if max_cost is None else _safe_float(max_cost, 0.0)
        if budget is not None and cost > budget + _COST_EPS:
            result["blocked_by"] = "cost"
            result["reason"] = "cost_over_budget_remaining"
            return result
        if ceiling is not None and cost > ceiling + _COST_EPS:
            result["blocked_by"] = "cost"
            result["reason"] = "cost_over_max_cost"
            return result
        result["checks"]["cost"] = True

        # 四道全过 —— 唯此一处返回 ok=True（fail-closed：其余路径全部 return 在前面）。
        result["ok"] = True
        result["reason"] = "all_checks_passed"
        return result
    except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        # 门卫自身异常 ⇒ **不得放行**（与 ai/tools.py 的 DangerGuard fail-closed 同口径）。
        result["ok"] = False
        result["blocked_by"] = result.get("blocked_by") or "internal_error"
        result["reason"] = "internal_error"
        result["detail"] = str(exc)
        return result


# ============================================================
# 3) 对照预测记账（append-only）
# ============================================================

def _judge_outcome(proposal: Any, actual: Dict[str, Any]) -> Tuple[str, str, str]:
    """判定一档 outcome，并返回 (outcome, predicted_value, observed_value)。

    **只读 actual_result**（红线 2）：`expected_discriminating_result` 仅作为
    **比对基准**，绝不单独充当"是否 hit"的证据。

    判定表：
      executed is False                        ⇒ "not_executed"（未执行，不进准确率分母）
      kind="distinguish_explanation"           ⇒ 实际判别结果与 expected **一致** ⇒ hit，否则 miss
      kind="resolve_prerequisite"              ⇒ prerequisite_resolved is True ⇒ hit
      kind="close_case"                        ⇒ case_closed is True ⇒ hit
      **任何字段缺失 / 类型不对 / 无法判定**     ⇒ "inconclusive"（绝不猜 hit）
    """
    # 0) 未执行：显式 executed=False ⇒ not_executed（不记 miss：闸拦下不等于预测错）。
    if _strict_bool(actual.get("executed")) is False:
        return ("not_executed",
                _safe_str(_prop_get(proposal, "expected_discriminating_result", "")), "")

    kind = _safe_str(_prop_get(proposal, "kind", ""))
    if kind not in ACTION_KINDS:
        return "inconclusive", "", ""  # 未知类别 ⇒ 无法判定（不猜）

    if kind == "distinguish_explanation":
        expected = _safe_str(_prop_get(proposal, "expected_discriminating_result", ""))
        observed = _safe_str(actual.get("discriminating_result"))
        if not expected or not observed:
            # 预测空 ⇒ 没有可证伪的判据；观测空 ⇒ 没有实际结果。两端任一缺失都不可判。
            return "inconclusive", expected, observed
        same = _norm_text(expected) == _norm_text(observed)
        return ("hit" if same else "miss"), expected, observed

    if kind == "resolve_prerequisite":
        # 要求字段**存在且为 bool**。缺失 / None / 字符串 ⇒ inconclusive。
        flag = _strict_bool(actual.get("prerequisite_resolved"))
        if flag is None:
            return ("inconclusive",
                    _safe_str(_prop_get(proposal, "resolves_prerequisite_for", "")), "")
        return ("hit" if flag else "miss"), "prerequisite_resolved", str(flag)

    # kind == "close_case"
    flag = _strict_bool(actual.get("case_closed"))
    if flag is None:
        return "inconclusive", "case_closed", ""
    return ("hit" if flag else "miss"), "case_closed", str(flag)


def record_outcome(proposal, actual_result, *, path=None) -> dict:
    """把实际结果**对照预测**记账（append-only JSONL，默认 _runtime_cache/audit/action_outcomes.jsonl）。

    `actual_result` 形如 `{"discriminating_result": str, "prerequisite_resolved": bool,
    "case_closed": bool, "requests_used": int, "cost_actual": float}`

    判定（**全部由 actual_result 决定**，见 `_judge_outcome`）：
      - kind="distinguish_explanation" ⇒ 实际判别结果与 expected 一致 ⇒ "hit"，否则 "miss"
      - kind="resolve_prerequisite"     ⇒ prerequisite_resolved ⇒ "hit"
      - kind="close_case"               ⇒ case_closed ⇒ "hit"
      - 任何字段缺失/无法判定 ⇒ "inconclusive"（**绝不猜 hit**）

    记账口径：
      - **append-only**：同 action_id 重复记账**全部保留**（重跑即新观测）。
      - `requests_used` / `cost_actual` 缺失 ⇒ 记 `None`（不填 0：0 会被
        requests_per_hit 当成"白拿的 hit"，把控制变量对照做废）。
      - 提案本身非法（如重新反序列化时丢了 kind）也**照记**，只是 outcome=inconclusive
        —— 宁可留下一条可解释的 inconclusive，也不要静默丢样本。

    返回 `{"ok": bool, "outcome": str, "path": str, "record": dict, "append_only": True}`。
    异常 ⇒ `{"ok": False, "outcome": "inconclusive", "reason": "internal_error"}`。
    """
    empty = {"ok": False, "outcome": "inconclusive", "reason": "", "path": "",
             "record": {}, "append_only": True}
    try:
        actual = actual_result if isinstance(actual_result, dict) else {}
        outcome, predicted, observed = _judge_outcome(proposal, actual)

        requests_used: Optional[int] = None
        raw_requests = actual.get("requests_used")
        if raw_requests is not None and not isinstance(raw_requests, bool):
            try:
                requests_used = max(0, int(raw_requests))
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                requests_used = None

        cost_actual: Optional[float] = None
        raw_cost = actual.get("cost_actual")
        if raw_cost is not None and not isinstance(raw_cost, bool):
            try:
                cost_actual = _safe_float(raw_cost, 0.0)
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                cost_actual = None

        record = {
            "ts": time.time(),
            "action_id": _safe_str(_prop_get(proposal, "action_id", "")),
            "kind": _safe_str(_prop_get(proposal, "kind", "")),
            "target": _safe_str(_prop_get(proposal, "target", "")),
            "explanation_id": _safe_str(_prop_get(proposal, "explanation_id", "")),
            "expected_discriminating_result": _safe_str(
                _prop_get(proposal, "expected_discriminating_result", "")),
            "resolves_prerequisite_for": _safe_str(
                _prop_get(proposal, "resolves_prerequisite_for", "")),
            "prediction_outcome": outcome,
            "predicted_value": predicted,
            "observed_value": observed,
            "requests_used": requests_used,
            "cost_estimate": _safe_float(_prop_get(proposal, "cost_estimate", 0.0), 0.0),
            "cost_actual": cost_actual,
            # astra 点名的另两个控制变量：额外凭证 / 额外人工介入（如实搬运，不推断）。
            "credentials_extra": _jsonable(actual.get("credentials_extra")) if actual.get("credentials_extra") is not None else None,
            "human_intervention": _jsonable(actual.get("human_intervention")) if actual.get("human_intervention") is not None else None,
            "module": "adaptive_actions",
        }
        target = _target_path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(record, ensure_ascii=False, sort_keys=True, default=str)
        # mode="a"：只追加（单次 write，行远小于 PIPE_BUF 量级，保证行完整）。
        with open(target, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        return {"ok": True, "outcome": outcome, "path": str(target),
                "record": record, "append_only": True}
    except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        empty["reason"] = "internal_error"
        empty["detail"] = str(exc)
        return empty


# ============================================================
# 4) 聚合：预测准确率 + 控制变量对照（requests_per_hit）
# ============================================================

def _iter_records(path: Path) -> Tuple[List[Dict[str, Any]], int]:
    """读 JSONL：坏行**跳过并计数**，绝不抛（"读不了几行"必须在报告里可见）。"""
    records: List[Dict[str, Any]] = []
    malformed = 0
    try:
        if not path.exists():
            return records, malformed
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    malformed += 1
                    continue
                if isinstance(obj, dict):
                    records.append(obj)
                else:
                    malformed += 1
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return records, malformed
    return records, malformed


def _empty_effectiveness(path: Any) -> Dict[str, Any]:
    return {
        "ok": True,
        "path": str(_target_path(path)),
        "exists": False,
        "records": 0,
        "malformed_lines": 0,
        "per_kind": {k: {"hit": 0, "miss": 0, "inconclusive": 0, "not_executed": 0, "total": 0}
                     for k in ACTION_KINDS},
        "totals": {o: 0 for o in PREDICTION_OUTCOMES},
        "decided": 0,
        "prediction_accuracy": None,
        "requests_total": 0,
        "hits_with_requests": 0,
        "requests_per_hit": None,
        "requests_all_records": 0,
        "requests_per_hit_all_records": None,
        "cost_per_hit": None,
        "control_comparison": {
            "requests_per_hit": None,
            "requests_per_hit_all_records": None,
            "misses_inconclusive_requests": 0,
            "extra_credentials_records": 0,
            "human_intervention_records": 0,
            "note": ("adaptive claim fails if gains disappear after controlling for extra "
                     "requests / credentials / human intervention"),
        },
    }


def proposal_effectiveness(path=None) -> dict:
    """聚合：per_kind 的 hit/miss/inconclusive 计数、**prediction_accuracy**、
    以及 astra 要的**控制变量对照**：requests_per_hit（每个 hit 花了多少请求）。

    **这是判断"自适应是否真的更好"的唯一依据** —— 若 hits 只靠更多请求堆出来，
    这个数不会改善（astra: "The adaptive claim fails if gains disappear after
    controlling for extra requests, extra credentials, or extra human intervention."）。

    口径（写死在此，避免下游各自解读）：
      - per_kind：ACTION_KINDS 恒存在四项计数（缺失记 0，不得缺键）。
      - prediction_accuracy = hit / (hit + miss)。
        **inconclusive 与 not_executed 都不进分母**：把无法判定算成 miss 会惩罚
        "诚实记账"，算成 hit 则是自证。两者只在 totals 里如实计数。
        分母为 0 ⇒ `None`（**不是 0.0**：没有已判定样本 ≠ 准确率为零）。
      - requests_per_hit = Σ(命中记录的 requests_used) / 命中数。
        仅统计**有请求数字段**的命中记录（缺失 ⇒ None，不计入分子也不计入分母），
        因此 `hits_with_requests` 一并给出：**若它远小于 hits，这个比值不可用**，
        调用方必须据此降低结论强度（这是"控制变量"的关键副作用）。
      - requests_per_hit_all_records = **全部记录**（含 miss / inconclusive 的记录）的
        requests_used 之和 / 命中数 —— **"每命中一次真正花了多少请求"**。
        两个都要给的原因：只统计 hits 的 requests_per_hit 会把"跑满 8 个变体只中 1 个"
        的固定变体表算成 1.0（看起来便宜），因为它看不见另外 7 次白耗。
        astra 的控制变量对照**必须看这一项**：自适应若不能同时降低它，
        收益就是"多花请求买来的"，主张不成立。
      - control_comparison：把 astra 点名的三个控制变量摊开
        （requests_per_hit / 额外凭证记录数 / 人工介入记录数）。

    比较用法（固定变体 vs 自适应，匹配样例上）：把**两批**记账分别聚合
    （例如 fixed 批次写一个 path、adaptive 批次写另一个 path），对比
    prediction_accuracy 与 requests_per_hit —— 只有在**每个 hit 的请求数不升高**的前提
    下准确率/命中量上升，自适应主张才成立。
    """
    report = _empty_effectiveness(path)
    try:
        target = _target_path(path)
        report["path"] = str(target)
        records, malformed = _iter_records(target)
        report["malformed_lines"] = malformed
        report["exists"] = target.exists()
        report["records"] = len(records)

        requests_hit_total = 0
        all_records_requests = 0
        hits_with_requests = 0
        cost_hit_total = 0.0
        cost_hit_count = 0
        miss_incon_requests = 0
        creds_records = 0
        human_records = 0

        for rec in records:
            outcome = _safe_str(rec.get("prediction_outcome"))
            if outcome not in PREDICTION_OUTCOMES:
                outcome = "inconclusive"  # 脏值不丢样本，但按最弱档计入
            report["totals"][outcome] += 1
            kind = _safe_str(rec.get("kind"))
            if kind in ACTION_KINDS:
                report["per_kind"][kind][outcome] += 1
                report["per_kind"][kind]["total"] += 1
            # 未知 kind 不进 per_kind（只覆盖三条已声明策略），但已计入 totals
            # —— 聚合不得静默吞掉不属于任何策略的记录。

            req = rec.get("requests_used")
            req_val: Optional[int] = None
            if isinstance(req, int) and not isinstance(req, bool) and req >= 0:
                req_val = req
            if req_val is not None:
                # 全记录请求数：**含 miss / inconclusive 的浪费**。固定变体表把预算
                # 花在没判别的变体上，只有这个数看得见（只统计 hits 会把固定表算成"便宜"）。
                all_records_requests += req_val
            if outcome == "hit":
                if req_val is not None:
                    requests_hit_total += req_val
                    hits_with_requests += 1
                cost = rec.get("cost_actual")
                if isinstance(cost, (int, float)) and not isinstance(cost, bool):
                    cost_hit_total += float(cost)
                    cost_hit_count += 1
            elif outcome in ("miss", "inconclusive") and req_val is not None:
                miss_incon_requests += req_val

            if rec.get("credentials_extra") not in (None, "", [], {}):
                creds_records += 1
            if rec.get("human_intervention") not in (None, "", [], {}):
                human_records += 1

        hits = report["totals"]["hit"]
        misses = report["totals"]["miss"]
        decided = hits + misses
        report["decided"] = decided
        report["prediction_accuracy"] = (hits / decided) if decided > 0 else None
        report["requests_total"] = requests_hit_total
        report["hits_with_requests"] = hits_with_requests
        report["requests_per_hit"] = (
            requests_hit_total / hits_with_requests) if hits_with_requests > 0 else None
        report["cost_per_hit"] = (cost_hit_total / cost_hit_count) if cost_hit_count > 0 else None
        report["requests_all_records"] = all_records_requests
        report["requests_per_hit_all_records"] = (
            all_records_requests / hits) if hits > 0 else None
        report["control_comparison"] = {
            "requests_per_hit": report["requests_per_hit"],
            "requests_per_hit_all_records": report["requests_per_hit_all_records"],
            "misses_inconclusive_requests": miss_incon_requests,
            "extra_credentials_records": creds_records,
            "human_intervention_records": human_records,
            "note": ("adaptive claim fails if gains disappear after controlling for extra "
                     "requests / credentials / human intervention"),
        }
        return report
    except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        report["ok"] = True          # fail-open：聚合失败也返回空结构，绝不打断主流程
        report["reason"] = "internal_error"
        report["detail"] = str(exc)
        return report


# ============================================================
# 5) 简单策略：从待处理 case 生成提案（**无 ML**）
# ============================================================

#: 各类动作的**基准成本**（量纲 = 预估请求数；调用方可用 case 里的 cost_estimate 覆盖）。
#: 依据：判别类动作要发对照请求（1.0）；前置条件类通常要凭证/额外握手（1.5）；
#: 收尾类只做记录/校验（0.4）。
_DEFAULT_COST_BY_KIND: Dict[str, float] = {
    "distinguish_explanation": 1.0,
    "resolve_prerequisite": 1.5,
    "close_case": 0.4,
}

#: 排序用的成本下限：cost 为 0 时 ratio 会发散成 inf，用 0.4 兜底（= 最便宜的动作成本）。
_PRIORITY_COST_FLOOR: float = 0.4


def _case_explanations(case: Any) -> List[Any]:
    """取出 case 的竞争解释列表（多个字段别名，顺序即优先级）。"""
    value = _first_value(case, ("explanations", "competing_explanations", "leading_explanations",
                                "hypotheses", "competing_hypotheses"))
    return _as_sequence(value)


def _case_prerequisite(case: Any) -> str:
    """取"阻塞性前置条件"的文本。已解（prerequisite_met is True）⇒ 空串。"""
    try:
        if isinstance(case, dict) and _strict_bool(case.get("prerequisite_met")) is True:
            return ""
        value = _first_value(case, ("blocking_prerequisite", "prerequisite",
                                    "missing_prerequisite", "blocked_by"))
        return _safe_str(value)
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return ""


def _case_is_closed_or_done(case: Any) -> bool:
    """已关闭 / 已办结的 case 不再提动作（否则会把力气花在死案上）。"""
    try:
        if not isinstance(case, dict):
            return True
        if _strict_bool(case.get("case_closed")) is True:
            return True
        if _strict_bool(case.get("closed")) is True:
            return True
        return _safe_str(case.get("status")).lower() in ("closed", "done", "resolved", "case_closed")
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return True


def _case_evidence_sufficient(case: Any) -> bool:
    try:
        if not isinstance(case, dict):
            return False
        if _strict_bool(case.get("evidence_sufficient")) is True:
            return True
        return _safe_str(case.get("status")).lower() == "evidence_sufficient"
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return False


def _case_id(case: Any, index: int) -> str:
    try:
        return _safe_str(_first_value(case, ("case_id", "id", "finding_id"))) or ("case-%d" % index)
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return "case-%d" % index


def _explanation_id(expl: Any) -> str:
    try:
        if isinstance(expl, dict):
            return _safe_str(_first_value(expl, ("id", "explanation_id", "name", "label")))
        return _safe_str(expl)
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return ""


def _score_proposal(kind: str, case: Dict[str, Any], *, n_explanations: int,
                    has_checkable_prediction: bool, cost: float) -> float:
    """**写死的**预期信息增益打分（无 ML、无权重学习、无历史自适应），返回 增益/成本。

    因子（每档都是可见的手工设定，改动即行为变更，必须同步测试）：
      基准增益 base：
        - resolve_prerequisite = 1.2 —— *最高*：阻塞性前置条件不解，下游一切都做不了，
          单个动作的**杠杆率**最大（解一件事 ⇒ 解锁一整片）。
        - distinguish_explanation = 1.0 —— 判别领先解释本来就是"自适应"的核心收益来源。
        - close_case = 0.8 —— 信息增益最低（证据已足够，只是记账收尾），但成本也最低，
          因此比值上常常仍排前面（按 spec：**按增益/成本降序**）。
      修正项：
        + 0.2 * (n_explanations - 2)（仅判别类，封顶 +0.6）—— 竞争解释越多，
          一次判别能消掉的不确定性越大；封顶避免"解释列表刷长度"把排序顶掉。
        + 0.3（仅判别类）—— 只有当动作**带可证伪预测**时才给：没有可观测成功条件的动作
          事后只能记 inconclusive，其"增益"是纸面的（这条正是 astra "record the result
          against that prediction" 的直接体现）。
        - 0.4（仅判别类，无预测时）—— **主动压低**（不是禁止：仍可能值得看一眼）。
        + 0.3（仅前置类）—— 带 resolves_prerequisite_for（明确解锁目标）时给：
          解锁目标可见 ⇒ 该收益可记账、可归因。
      成本：cost（调用方可覆盖；本函数只做除法，下限 _PRIORITY_COST_FLOOR 防止发散）。
    """
    if kind == "resolve_prerequisite":
        gain = 1.2 + (0.3 if _safe_str(case.get("resolves_prerequisite_for")) else 0.0)
    elif kind == "distinguish_explanation":
        extra = min(0.6, 0.2 * max(0, n_explanations - 2))
        gain = 1.0 + extra + (0.3 if has_checkable_prediction else -0.4)
    else:  # close_case
        gain = 0.8
    effective_cost = max(_PRIORITY_COST_FLOOR, _safe_float(cost, _PRIORITY_COST_FLOOR))
    return gain / effective_cost


def suggest_actions(cases, *, max_proposals=5) -> list:
    """**简单策略**（不用 ML）：从待处理 case 里挑出值得提动作的，按 astra 的三类生成提案：
      ① 有多个竞争解释 ⇒ distinguish_explanation（带可证伪预测）
      ② 被某前置条件挡住 ⇒ resolve_prerequisite（带解锁目标）
      ③ 证据已足够 ⇒ close_case

    返回 `ActionProposal` 列表，**按"预期信息增益/成本"降序**（每个因子写注释解释，
    见 `_score_proposal`）；同一比值按 action_id 升序，保证**确定性**输出。

    规则细节（全部可见、无学习成分）：
      - 每个 case **最多产出一条**提案：三类里取 priority 最高的一档
        （一个 case 同时"有 2 个解释"且"被前置挡住"时，比较的是比值，不是先来后到）。
      - 已办结（case_closed / closed / status ∈ closed|done|resolved）的 case **跳过**。
      - 竞争解释 >= 2 才算"多解释"；"被前置挡住"看 blocking_prerequisite /
        prerequisite / missing_prerequisite / blocked_by（已解则不算）；
        "证据已足够"看 evidence_sufficient 或 status == "evidence_sufficient"。
      - max_proposals 为上限（默认 5）；非法值 ⇒ 用默认；<=0 ⇒ 返回空列表。

    fail-open：任何异常 ⇒ `[]`（提案生成失败绝不能打断扫描主流程）。
    """
    try:
        try:
            limit = int(max_proposals)
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            limit = 5
        if limit <= 0:
            return []
        proposals: List[ActionProposal] = []
        for index, raw_case in enumerate(_as_sequence(cases)):
            try:
                case: Dict[str, Any] = raw_case if isinstance(raw_case, dict) else {}
                if _case_is_closed_or_done(case):
                    continue
                case_id = _case_id(case, index)
                target = _safe_str(_first_value(case, ("target", "url", "host", "asset"))) or case_id

                expls = _case_explanations(case)
                prereq = _case_prerequisite(case)
                sufficient = _case_evidence_sufficient(case)

                # ① 多个竞争解释 ⇒ 判别动作。预测来自 case；缺失时由前两条解释合成
                #    "可观测结果能区分 X 与 Y"（仍是可证伪的表述，绝不是恒真式）。
                candidates: List[ActionProposal] = []
                if len(expls) >= 2:
                    exp_id = _explanation_id(expls[0])
                    expected = _safe_str(_first_value(case, ("expected_discriminating_result",
                                                             "discriminating_result")))
                    if not expected:
                        a, b = _explanation_id(expls[0]), _explanation_id(expls[1])
                        if a and b:
                            expected = "可观测结果能区分 %s 与 %s" % (a, b)
                    cost_d = _safe_float(case.get("cost_estimate"),
                                         _DEFAULT_COST_BY_KIND["distinguish_explanation"])
                    candidates.append(ActionProposal(
                        "%s:distinguish:%s" % (case_id, exp_id or "lead"),
                        "distinguish_explanation",
                        target=target,
                        params={"explanations": [str(e) for e in expls][:8]},
                        explanation_id=exp_id,
                        expected_discriminating_result=expected,
                        cost_estimate=cost_d,
                    ))
                # ② 被前置条件挡住 ⇒ 解锁动作（解锁目标可见 ⇒ 收益可归因）。
                if prereq:
                    down = (_safe_str(_first_value(case, ("resolves_prerequisite_for", "unblocks",
                                                          "unlock_target")))
                            or "%s:downstream" % case_id)
                    cost_p = _safe_float(case.get("cost_estimate"),
                                         _DEFAULT_COST_BY_KIND["resolve_prerequisite"])
                    candidates.append(ActionProposal(
                        "%s:resolve:%s" % (case_id, prereq[:40]),
                        "resolve_prerequisite",
                        target=target or prereq,
                        params={"prerequisite": prereq},
                        explanation_id=_safe_str(_first_value(case, ("explanation_id",
                                                                     "leading_explanation"))),
                        resolves_prerequisite_for=down,
                        cost_estimate=cost_p,
                    ))
                # ③ 证据已足够 ⇒ 收尾动作（信息增益最低、成本也最低 ⇒ 比值常排前面）。
                if sufficient:
                    cost_c = _safe_float(case.get("cost_estimate"),
                                         _DEFAULT_COST_BY_KIND["close_case"])
                    candidates.append(ActionProposal(
                        "%s:close" % case_id,
                        "close_case",
                        target=target,
                        params={"evidence": "sufficient"},
                        cost_estimate=cost_c,
                    ))

                for prop in candidates:
                    ratio = _score_proposal(prop.kind, case,
                                            n_explanations=len(expls),
                                            has_checkable_prediction=bool(
                                                prop.expected_discriminating_result),
                                            cost=prop.cost_estimate)
                    prop.priority = ratio
                    # 同时留一份"未除以成本"的增益，便于事后解释排序（ratio 相同时看它）。
                    prop.info_gain = ratio * max(_PRIORITY_COST_FLOOR,
                                                 prop.cost_estimate or _PRIORITY_COST_FLOOR)
                if candidates:
                    candidates.sort(key=lambda p: (-p.priority, p.action_id))
                    proposals.append(candidates[0])  # 每个 case 只出一条：取比值最高档
            except Exception:  # noqa: BLE001 - T15: 单条 case 异常不得影响其余 case
                continue

        proposals.sort(key=lambda p: (-p.priority, p.action_id))  # 全局：增益/成本降序
        return proposals[:limit]
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return []
