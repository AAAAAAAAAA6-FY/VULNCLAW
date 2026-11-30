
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
    # P1-10(b): Two-section action contract + executor for reading the contract + G8's blocked_by value
    "ACTION_CONTRACT_FIELDS",
    "BLAST_RADIUS_LEVELS",
    "FORBIDDEN_ACTIONS",
    "ACTION_CONTRACT",
    "GUARD_INTERNAL_ERROR",
    "ActionContractExecutor",
    "contract_for_action",
    "ActionProposal",
    "validate_proposal",
    "record_outcome",
    "proposal_effectiveness",
    "suggest_actions",
]

ACTION_KINDS: Tuple[str, ...] = (
    "distinguish_explanation",
    "resolve_prerequisite",
    "close_case",
)

#: Otherwise, "over-blocking" might be misinterpreted as "poor prediction."
PREDICTION_OUTCOMES: Tuple[str, ...] = ("hit", "miss", "inconclusive", "not_executed")

SIDE_EFFECT_LEVELS: Tuple[str, ...] = ("read", "write", "destructive")

#: Only allow passage - "write" is acceptable, but "destructive" must be explicitly taken on by humans/upper layers.
DESTRUCTIVE_SIDE_EFFECTS: Tuple[str, ...] = ("destructive",)

DEFAULT_ACTION_OUTCOMES_PATH: Path = RUNTIME_DIR / "audit" / "action_outcomes.jsonl"

_COST_EPS: float = 1e-9

#: record_outcome / proposal_effectiveness has another meaning ("accounting failure"), do not mix the two.
GUARD_INTERNAL_ERROR: str = "guard_internal_error"


# ============================================================
# 1b) Two-section action contract (P1-10(b))
# ============================================================
#
# "Contract completion: expand tool_directory.yaml from three fields to eight fields",
# and GPT's key supplement is adopted: **"Security restrictions must be enforced by the executor reading the same contract"**.
#
# Why the contract is in this **module** instead of tool_directory.yaml:
# Both are many-to-many: an action can use a tool or an existing engine probe. Placing the action contract in
# its location (validate_proposal's host) ensures the contract and the guardian reading it are of the same origin ⇒ no issues will arise
# Classic failure of 'Contract written in A, mandatory in B, drifting on both sides'.
#
#   danger                         → blast_radius + idempotency + max_calls_per_scan
# ver (version fixation) → version prerequisite in requires_prerequisite.

# Contract's eight field names (**order as in document**; guards assert 'every action is present').
ACTION_CONTRACT_FIELDS: Tuple[str, ...] = (
    "when_to_use",
    "evidence_shape",
    "limitations",
    "blast_radius",
    "idempotency",
    "max_calls_per_scan",
    "expected_discriminating_result",
    "requires_prerequisite",
)

# - BLAST_RADIUS_LEVELS is the input domain of the **contract**, with an extra 'probe' level.
BLAST_RADIUS_LEVELS: Tuple[str, ...] = ("read", "probe", "write", "destructive")

# Strict prohibition of actions (not in the first batch, not in the gray area): executor rejects on sight, no switches provided.
# Future entry into the gray area requires the prior implementation of 'parameter-level contract + typed adapter'.
FORBIDDEN_ACTIONS: Tuple[str, ...] = ("sqlmap",)

# First batch of 6 actions' eight-character contract. **Every field must be non-empty** (guards assert each).
#:
# (Not prose): Executors/audit scripts can be parsed by prefix, guards also assert 'boundary is really written in'.
ACTION_CONTRACT: Dict[str, Dict[str, Any]] = {
    "controlled_http_diff": {
        "when_to_use": (
            "已拿到同一 endpoint 的基线响应，需要一次受控变体来判别两条竞争解释"
            "（例如「参数未过滤」vs「过滤但回显被编码」）时"
        ),
        "evidence_shape": (
            "pair{baseline:{status,headers_whitelisted,body_sha256,length},"
            "probe:{...},differential{status_delta,length_delta,echo_offsets[]}}"
        ),
        "limitations": [
            "session_dependent",
            "rate_limit_sensitive",
            "waf_aware",
            "no_redirect_follow",           # Redirection must be explicitly disabled: following moves the measurement point to another host.
            "response_truncated",
        ],
        "blast_radius": "read",
        "idempotency": True,
        "max_calls_per_scan": 40,
        "expected_discriminating_result": (
            "同一 payload 在 baseline 与 probe 之间的 status/length/echo 至少一项出现"
            "**可复现**差异，且第二次重复观测一致（首轮差异不算：噪声也会产生差异）"
        ),
        "requires_prerequisite": ["host_resolved", "scope_verified"],
    },
    "endpoint_discovery": {
        "when_to_use": "已有存活站点与初始 endpoint 集，需要二次发现隐藏路径/JS 引用时才用",
        "evidence_shape": "url_set[]（去重后，每条带 discovered_from 与 depth）",
        "limitations": [
            "rate_limit_sensitive",
            "depth_capped",
            "external_links_dropped",
            "js_rendered_partial",
        ],
        "blast_radius": "probe",
        "idempotency": True,
        "max_calls_per_scan": 3,
        "expected_discriminating_result": (
            "出现**初始 endpoint 集之外**的新 URL，且该 URL 可被一次独立 GET 复核为 200/30x"
        ),
        "requires_prerequisite": ["host_resolved", "scope_verified"],
    },
    "path_enum": {
        "when_to_use": "需要在一个**已确认存在**的目录下做小范围路径猜测，且先用通配响应校准过",
        "evidence_shape": "hit_list[]{path,status,length,words,lines,calibrated_by}",
        "limitations": [
            "rate_limit_sensitive",
            "waf_aware",
            "wildcard_response",
            "wordlist_dependent",
            "candidate_capped",
        ],
        "blast_radius": "probe",
        "idempotency": True,
        "max_calls_per_scan": 3,
        "expected_discriminating_result": (
            "出现与通配响应**可区分**的命中（status/length 至少一项落在通配基线之外），"
            "且同一路径的第二次请求仍复现该差异"
        ),
        "requires_prerequisite": ["host_resolved", "scope_verified", "wildcard_calibrated"],
    },
    "template_scan": {
        "when_to_use": "存在**已审核模板清单**（模板 ID + 摘要固定），需要对已知 CVE/配置类问题做判定时",
        "evidence_shape": "template_hits[]{template_id,template_sha256,severity,matcher,extracted[]}",
        "limitations": [
            "template_set_fixed",
            "severity_cap:info,low,medium",
            "exclude_tag:intrusive",
            "template_not_finished",
            "waf_aware",
        ],
        "blast_radius": "probe",
        "idempotency": True,
        "max_calls_per_scan": 2,
        "expected_discriminating_result": (
            "某模板的 matcher 在**目标实际响应**上成立并带出可复核的 extracted 值；"
            "仅有模板加载日志/仅有一条 info 级 fingerprint 不算发现"
        ),
        "requires_prerequisite": ["host_resolved", "scope_verified", "template_whitelist"],
    },
    "engine_probe": {
        "when_to_use": "候选 finding 已由引擎给出，需要在**同一判据**下做一次受限复现时才用",
        "evidence_shape": "probe_result{engine,vuln_type,request_digest,response_digest,verdict}",
        "limitations": [
            "engine_specific",
            "session_dependent",
            "no_payload_escalation",
        ],
        "blast_radius": "write",
        "idempotency": False,
        "max_calls_per_scan": 2,
        "expected_discriminating_result": (
            "引擎判据在复现请求上**再次成立**，且 response_digest 与首次一致（漂移即 inconclusive）"
        ),
        "requires_prerequisite": ["host_resolved", "scope_verified", "candidate_finding"],
    },
    "oob_verification": {
        "when_to_use": "盲打类候选（SSRF/盲 XSS/XXE）需要**带外回调**才能判别时才用，且必须是单独开关打开的状态",
        "evidence_shape": "callback_record{token,protocol,source_ip,received_at,raw_request_digest}",
        "limitations": [
            "oob_channel_dependent",
            "callback_window",
            "attribution_required",         # Must rely on a unique token for attribution, not on time guessing.
            "egress_sensitive",
        ],
        "blast_radius": "probe",
        "idempotency": True,
        "max_calls_per_scan": 3,
        "expected_discriminating_result": (
            "收到携带**本次唯一 token** 的回调（协议/来源 IP/时间窗三项均可归属），"
            "且同 token 的重复回调不改变结论"
        ),
        "requires_prerequisite": ["host_resolved", "scope_verified", "oob_channel"],
    },
}


def contract_for_action(action_key: Any) -> Optional[Dict[str, Any]]:
    """取某动作的契约（**深副本**，防调用方就地改写全局常量）。未知 ⇒ None。

    fail-open：任何异常 ⇒ None（取契约失败必须表现成"没有契约"，由门卫拒绝，
    而不是抛到调用方）。

    为什么必须是**深**副本（守卫实测抓到的真缺陷，2026-10-25）：
    第一版用的是 `dict(entry)` 浅拷贝 ⇒ `limitations` / `requires_prerequisite`
    这两个**列表字段仍与全局常量共享同一对象**。调用方一次
    `contract["limitations"].append("x")` 就把模块级 `ACTION_CONTRACT` 改了，
    本进程内所有后续读取（包括别的测试）都拿到被污染的契约。
    对"安全边界"来说这是最坏的失效方式：**改的是那条 severity_cap 边界**。
    项目红线 3 禁止把状态放在模块级可变对象里，深拷贝是这条红线的直接落实。
    """
    try:
        key = _safe_str(action_key)
        if not key:
            return None
        entry = ACTION_CONTRACT.get(key)
        if not isinstance(entry, dict):
            return None
        return _deep_copy_json(entry)
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process.
        return None


def _deep_copy_json(value: Any) -> Any:
    """JSON 形状（dict/list/标量）的深拷贝。**不引入 copy 模块**以守住 import 白名单
    （既有守卫断言本模块只允许 json/time/pathlib/typing/__future__/vulnclaw.paths）。

    非 JSON 形状的对象退回 `json.dumps(default=str)` 往返，仍得到独立副本。
    """
    try:
        return json.loads(json.dumps(value, ensure_ascii=False, default=str))
    except Exception:  # noqa: BLE001 - Bottom-line: At least provide a shallow copy as a fallback.
        try:
            return dict(value) if isinstance(value, dict) else value
        except Exception:  # noqa: BLE001
            return value


def _blast_to_side_effect(blast_radius: Any) -> str:
    """契约爆炸半径 → 第三道闸的副作用等级（单向映射，未知 ⇒ 空串 = 必被拒）。

    read  → read
    probe → read      （probe 是"只探测不改状态"，在副作用维度上与 read 同级；
                        它比 read 多出来的只有"会发出更多请求"这一层，由
                        max_calls_per_scan / cost 管，不由副作用闸管）
    write → write
    destructive → destructive
    其余 → ""（第三道闸会判 unknown_side_effect_level ⇒ 拒）
    """
    level = _safe_str(blast_radius).lower()
    if level in ("read", "probe"):
        return "read"
    if level == "write":
        return "write"
    if level == "destructive":
        return "destructive"
    return ""


class ActionContractExecutor:
    """**读契约的执行器**（P1-10(b) 的核心：安全限制不能只写给人看）。

    为什么需要一个类而不是再写一个纯函数：`max_calls_per_scan` 是**每次扫描的局部
    计数**，必须有地方存。把它做成模块级可变状态会让两次扫描互相污染（等于没限制），
    做成全局配置又违反本模块红线 3（不读 settings）。所以：**每次扫描 new 一个实例**，
    计数随实例销毁。

    执行顺序（任一步不过 ⇒ 不执行，且 blocked_by 可读定位）：
      0. 门卫自身异常            ⇒ ok=False, blocked_by="guard_internal_error"（G8）
      1. 动作在契约里吗          ⇒ 否：blocked_by="contract"
      2. 动作是否硬禁止（sqlmap） ⇒ 是：blocked_by="contract"（无开关可绕）
      3. requires_prerequisite 满足吗 ⇒ 否：blocked_by="prerequisites"
      4. 调用预算（**只对 write/destructive 强制**）
                                 ⇒ 超：blocked_by="max_calls_per_scan"
      5. 四道闸（scope/prereq/副作用/成本，复用 validate_proposal）
      6. 全过 ⇒ 计数 +1，ok=True

    **read/probe 不消耗调用预算**（blast_radius 的语义：只读动作反复观测不改变目标状态，
    其风险由 cost 预算而不是次数管）。这条是设计文档 §4.3.1 的 `blast_radius` 语义，
    也是本类必须真读 blast_radius 的理由 —— 不是记录一下，而是决定走哪条分支。
    """

    BUDGETED_BLAST_RADII: Tuple[str, ...] = ("write", "destructive")

    def __init__(self, contract: Optional[Dict[str, Dict[str, Any]]] = None):
        # Constructor fail-open: contract transfer failure ⇒ empty contract (thus all actions are rejected by 'no contract').
        try:
            src = contract if isinstance(contract, dict) else ACTION_CONTRACT
            self._contract: Dict[str, Dict[str, Any]] = {
                _safe_str(k): _deep_copy_json(v) for k, v in src.items() if isinstance(v, dict)
            }
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process.
            self._contract = {}
        self._calls: Dict[str, int] = {}

    def calls_used(self, action_key: Any) -> int:
        """该动作本轮已**放行执行**的次数（被拒的不计入 —— 被拒没有执行）。"""
        try:
            return int(self._calls.get(_safe_str(action_key), 0))
        except Exception:  # noqa: BLE001
            return 0

    def snapshot(self) -> Dict[str, int]:
        """本轮计数快照（确定性排序，便于写进报告）。"""
        try:
            return dict(sorted(self._calls.items()))
        except Exception:  # noqa: BLE001
            return {}

    def reset(self) -> None:
        """清空本轮计数（下一次扫描重新开始）。"""
        self._calls = {}

    def execute(self, action_key: Any, *, scope_ok=None, prerequisites_met=None,
                satisfied_prerequisites: Optional[Sequence[Any]] = None,
                budget_remaining=None, allow_destructive=False,
                cost_estimate: float = 0.0,
                params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """按契约执行一次动作（**只放行，不真的发请求**；真实执行由调用方继续做）。

        返回值恒为结构完整的 dict（键恒存在），异常一律 fail-closed。
        """
        key = ""
        out: Dict[str, Any] = {
            "ok": False,
            "action_key": "",
            "blocked_by": "",
            "reason": "",
            "blast_radius": "",
            "max_calls_per_scan": 0,
            "calls_used": 0,
            "budgeted": False,
            "contract": {},
            "notes": [],
            "gate": {},
        }
        try:
            key = _safe_str(action_key)
            out["action_key"] = key

            # ---- 1) Contract existence (no contract, no security boundary ⇒ reject) ----
            entry = self._contract.get(key)
            if not isinstance(entry, dict):
                out["blocked_by"] = "contract"
                out["reason"] = "action_not_in_contract"
                return out
            out["contract"] = dict(entry)

            # ---- 2) Strict prohibition of actions (sqlmap: not in the first batch, not in the gray area) ----
            if key in FORBIDDEN_ACTIONS:
                out["blocked_by"] = "contract"
                out["reason"] = "action_forbidden:%s" % key
                return out

            blast = _safe_str(entry.get("blast_radius")).lower()
            out["blast_radius"] = blast
            try:
                cap = int(entry.get("max_calls_per_scan"))
            except Exception:  # noqa: BLE001 - Non-integers are considered unlimited (but still logged).
                cap = 0
            out["max_calls_per_scan"] = cap

            # ---- 3) requires_prerequisite (contract read, not declarative by the caller) ----
            need = [str(x) for x in _as_sequence(entry.get("requires_prerequisite")) if str(x)]
            have = {str(x) for x in _as_sequence(satisfied_prerequisites) if str(x)}
            missing = [n for n in need if n not in have]
            if missing:
                out["blocked_by"] = "prerequisites"
                out["reason"] = "prerequisite_missing:" + ",".join(sorted(missing))
                out["notes"].append("required=%s" % ",".join(need))
                return out

            budgeted = blast in self.BUDGETED_BLAST_RADII
            out["budgeted"] = budgeted
            used = self.calls_used(key)
            out["calls_used"] = used
            if budgeted:
                if cap <= 0:
                    out["blocked_by"] = "max_calls_per_scan"
                    out["reason"] = "max_calls_per_scan_invalid:%r" % (entry.get("max_calls_per_scan"),)
                    return out
                if used >= cap:
                    out["blocked_by"] = "max_calls_per_scan"
                    out["reason"] = "max_calls_per_scan_exceeded:%d/%d" % (used, cap)
                    return out
            else:
                out["notes"].append(
                    "blast_radius=%s 不受调用预算约束（只读档由 cost 预算而非次数管）" % blast)

            # ---- 5) Four checkpoints (side effect level derived from **contract**, not declared by the caller) ----
            gate = validate_proposal(
                {"action_id": key, "kind": "distinguish_explanation",
                 "cost_estimate": cost_estimate, "params": dict(params or {})},
                scope_ok=scope_ok,
                prerequisites_met=prerequisites_met,
                side_effect_level=_blast_to_side_effect(blast),
                budget_remaining=budget_remaining,
                allow_destructive=allow_destructive,
            )
            out["gate"] = dict(gate) if isinstance(gate, dict) else {}
            if not bool(out["gate"].get("ok")):
                out["blocked_by"] = _safe_str(out["gate"].get("blocked_by")) or "unknown"
                out["reason"] = _safe_str(out["gate"].get("reason")) or "gate_denied"
                return out

            self._calls[key] = used + 1
            out["calls_used"] = used + 1
            out["ok"] = True
            out["reason"] = "executed"
            return out
        except Exception as exc:  # noqa: BLE001 - G8: If the guard itself is abnormal, reject execution.
            out["ok"] = False
            out["blocked_by"] = GUARD_INTERNAL_ERROR
            out["reason"] = "guard_internal_error"
            out["detail"] = str(exc)
            return out


# ============================================================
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
    except Exception:  # noqa: BLE001 - T15: Transfer layer exceptions must not be uploaded.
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
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process.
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
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process.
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
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions should not interrupt the main process.
        return _safe_str(value)


def _prop_get(proposal: Any, field: str, default: Any = "") -> Any:
    """同时接受 ActionProposal **与 dict**（记账调用方可能刚从 JSON 反序列化回来）。"""
    try:
        if isinstance(proposal, dict):
            return proposal.get(field, default)
        return getattr(proposal, field, default)
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions should not interrupt the main process.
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
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions should not interrupt the main process.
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
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions should not interrupt the main process.
        return []


# ============================================================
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
        # Constructor also fail-open: Any failed operation does not throw, just fields degrade to default values.
        try:
            self.action_id = _safe_str(action_id)
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions should not interrupt the main process.
            self.action_id = ""
        try:
            self.kind = _safe_str(kind)
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions should not interrupt the main process.
            self.kind = ""
        self.target = _safe_str(target)
        try:
            self.params: Dict[str, Any] = dict(params) if params is not None else {}
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            self.params = {}
        self.explanation_id = _safe_str(explanation_id)
        self.expected_discriminating_result = _safe_str(expected_discriminating_result)
        self.resolves_prerequisite_for = _safe_str(resolves_prerequisite_for)
        self.cost_estimate = _safe_float(cost_estimate, 0.0)
        # The following two items are written by suggest_actions during scoring (sorting criteria; default value for manually constructed proposals)
        self.info_gain = 0.0
        self.priority = 0.0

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
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            return {"action_id": "", "kind": "", "target": "", "params": {},
                    "explanation_id": "", "expected_discriminating_result": "",
                    "resolves_prerequisite_for": "", "cost_estimate": 0.0,
                    "info_gain": 0.0, "priority": 0.0}

    def __repr__(self) -> str:
        try:
            return ("<ActionProposal %r kind=%r target=%r cost=%s prio=%.4f>"
                    % (self.action_id, self.kind, self.target, self.cost_estimate, self.priority))
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
            return "<ActionProposal ?>"


# ============================================================
# ============================================================

def _validate_proposal_inner(proposal, *, scope_ok=None, prerequisites_met=None,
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

        if scope_ok is not True:
            result["blocked_by"] = "scope"
            result["reason"] = "scope_not_verified" if scope_ok is None else "scope_denied"
            return result
        result["checks"]["scope"] = True

        if prerequisites_met is not True:
            result["blocked_by"] = "prerequisites"
            result["reason"] = ("prerequisites_not_verified" if prerequisites_met is None
                                else "prerequisites_unmet")
            return result
        result["checks"]["prerequisites"] = True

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

        result["ok"] = True
        result["reason"] = "all_checks_passed"
        return result
    except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        # Gatekeeper's own exception ⇒ **Do not allow passage** (same as ai/tools.py's DangerGuard fail-closed)
        result["ok"] = False
        result["blocked_by"] = result.get("blocked_by") or "internal_error"
        result["reason"] = "internal_error"
        result["detail"] = str(exc)
        return result


def validate_proposal(proposal, *, scope_ok=None, prerequisites_met=None,
                      side_effect_level="read", budget_remaining=None,
                      max_cost=None, allow_destructive=False) -> dict:
    """**G8 门卫**：四道闸的 fail-closed 外层（内部实现见 `_validate_proposal_inner`）。

    为什么需要这一层（2026-10-25 实测，不是推断）
    ------------------------------------------------
    `_validate_proposal_inner` 的 try 从 `result` 字典构造**之后**才起（原第 352 行），
    而 `result` 里有两处**在 try 之外**求值：

        "side_effect_level": _safe_str(side_effect_level),      # 原 :349
        "allow_destructive": bool(allow_destructive),           # 原 :350

    实测（`_runtime_cache/tmp/probe_g8.py`，改前）：
        allow_destructive=Boom()（__bool__ 抛 RuntimeError）
        ⇒ RuntimeError: boom-in-bool 直接冒到调用方，`validate_proposal` **没有返回**。

    调用方 `phases_verify.py:1792` 的 `_adaptive_candidate_run` 外面的 `:2017`
    捕获后 **回落既有逐条遍历并继续执行候选** —— 即：门卫自己坏了 ⇒ 动作照跑。
    这就是 fail-open（"异常 = 放行"），也正是 G8 要消灭的语义。

    本层语义（三条，缺一不可）
    --------------------------
    1. **异常 = 拒绝**：内层抛任何异常 ⇒ `ok=False, blocked_by="guard_internal_error"`，
       与 dispatcher.py:1322-1326 的 DangerGuard 处理同口径。
    2. **返回值形状仍然单调**：门卫只要没有**明确**产出 `ok=True`，调用方拿到的就是 False
       —— 包括"内层返回了非 dict""返回了缺 ok 键的 dict""返回了 ok 为真值但非 True"
       这些畸形返回（`ok is True` 严格判定，不做 truthiness 宽松处理）。
    3. **fail-open 的位置不变**：本模块红线 4 说四个公开函数"异常吞掉并返回空但结构完整
       的结果"—— 本层正是它的实现方式。**fail-open 指的是"不打断调用方"，
       不是"放行动作"**；两者在这里首次被拆开写清楚。
    """
    try:
        gate = _validate_proposal_inner(
            proposal,
            scope_ok=scope_ok,
            prerequisites_met=prerequisites_met,
            side_effect_level=side_effect_level,
            budget_remaining=budget_remaining,
            max_cost=max_cost,
            allow_destructive=allow_destructive,
        )
        if not isinstance(gate, dict):
            return {
                "ok": False, "blocked_by": GUARD_INTERNAL_ERROR,
                "reason": "guard_bad_return", "detail": repr(type(gate)),
                "checks": {"scope": False, "prerequisites": False,
                           "side_effects": False, "cost": False},
                "action_id": "", "kind": "", "cost_estimate": 0.0,
                "side_effect_level": "", "allow_destructive": False,
            }
        if gate.get("ok") is not True:
            gate["ok"] = False
        return gate
    except Exception as exc:  # noqa: BLE001 - G8: Gatekeeper's own exception ⇒ Refuse execution (fail-closed)
        return {
            "ok": False,
            "blocked_by": GUARD_INTERNAL_ERROR,
            "reason": "guard_internal_error",
            "detail": str(exc),
            "checks": {"scope": False, "prerequisites": False,
                       "side_effects": False, "cost": False},
            "action_id": "", "kind": "", "cost_estimate": 0.0,
            "side_effect_level": "", "allow_destructive": False,
        }


# ============================================================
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
    if _strict_bool(actual.get("executed")) is False:
        return ("not_executed",
                _safe_str(_prop_get(proposal, "expected_discriminating_result", "")), "")

    kind = _safe_str(_prop_get(proposal, "kind", ""))
    if kind not in ACTION_KINDS:
        return "inconclusive", "", ""

    if kind == "distinguish_explanation":
        expected = _safe_str(_prop_get(proposal, "expected_discriminating_result", ""))
        observed = _safe_str(actual.get("discriminating_result"))
        if not expected or not observed:
            return "inconclusive", expected, observed
        same = _norm_text(expected) == _norm_text(observed)
        return ("hit" if same else "miss"), expected, observed

    if kind == "resolve_prerequisite":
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
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                requests_used = None

        cost_actual: Optional[float] = None
        raw_cost = actual.get("cost_actual")
        if raw_cost is not None and not isinstance(raw_cost, bool):
            try:
                cost_actual = _safe_float(raw_cost, 0.0)
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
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
            "credentials_extra": _jsonable(actual.get("credentials_extra")) if actual.get("credentials_extra") is not None else None,
            "human_intervention": _jsonable(actual.get("human_intervention")) if actual.get("human_intervention") is not None else None,
            "module": "adaptive_actions",
        }
        target = _target_path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(record, ensure_ascii=False, sort_keys=True, default=str)
        with open(target, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        return {"ok": True, "outcome": outcome, "path": str(target),
                "record": record, "append_only": True}
    except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        empty["reason"] = "internal_error"
        empty["detail"] = str(exc)
        return empty


# ============================================================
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
                except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                    malformed += 1
                    continue
                if isinstance(obj, dict):
                    records.append(obj)
                else:
                    malformed += 1
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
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
                outcome = "inconclusive"
            report["totals"][outcome] += 1
            kind = _safe_str(rec.get("kind"))
            if kind in ACTION_KINDS:
                report["per_kind"][kind][outcome] += 1
                report["per_kind"][kind]["total"] += 1
            # —— Aggregation must not silently swallow records that do not belong to any strategy.

            req = rec.get("requests_used")
            req_val: Optional[int] = None
            if isinstance(req, int) and not isinstance(req, bool) and req >= 0:
                req_val = req
            if req_val is not None:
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
    except Exception as exc:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
        report["ok"] = True          # fail-open: Return empty structure on aggregation failure, never interrupt the main process
        report["reason"] = "internal_error"
        report["detail"] = str(exc)
        return report


# ============================================================
# ============================================================

_DEFAULT_COST_BY_KIND: Dict[str, float] = {
    "distinguish_explanation": 1.0,
    "resolve_prerequisite": 1.5,
    "close_case": 0.4,
}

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
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point of exception must not interrupt the main process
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
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point of exception must not interrupt the main process
        return True


def _case_evidence_sufficient(case: Any) -> bool:
    try:
        if not isinstance(case, dict):
            return False
        if _strict_bool(case.get("evidence_sufficient")) is True:
            return True
        return _safe_str(case.get("status")).lower() == "evidence_sufficient"
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point of exception must not interrupt the main process
        return False


def _case_id(case: Any, index: int) -> str:
    try:
        return _safe_str(_first_value(case, ("case_id", "id", "finding_id"))) or ("case-%d" % index)
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point of exception must not interrupt the main process
        return "case-%d" % index


def _explanation_id(expl: Any) -> str:
    try:
        if isinstance(expl, dict):
            return _safe_str(_first_value(expl, ("id", "explanation_id", "name", "label")))
        return _safe_str(expl)
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point of exception must not interrupt the main process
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
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point of exception must not interrupt the main process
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
                    prop.info_gain = ratio * max(_PRIORITY_COST_FLOOR,
                                                 prop.cost_estimate or _PRIORITY_COST_FLOOR)
                if candidates:
                    candidates.sort(key=lambda p: (-p.priority, p.action_id))
                    proposals.append(candidates[0])
            except Exception:  # noqa: BLE001 - T15: Single case exception must not affect other cases
                continue

        proposals.sort(key=lambda p: (-p.priority, p.action_id))
        return proposals[:limit]
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point of exception must not interrupt the main process
        return []
