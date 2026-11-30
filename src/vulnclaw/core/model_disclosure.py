# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.

"""基座模型披露（foundation model disclosure）与变更再证明（re-attestation）。

为什么要有这个模块
------------------
本平台的 AI 层**不是自研模型**，而是可切换的第三方基座模型：同一份扫描代码在不同
`AI_MODELS` / `AI_MODEL_CONFIGS` 下会把数据发到不同厂商的不同端点。对交付方而言，
「本次运行到底把什么发给了谁、由谁托管、哪些能力被依赖」必须在交付前能回答；
而模型池是**运行期可变**的（改一行 `.env` 就换模型）—— 换了模型却不重新披露，
披露当场过期，事故复盘时无法回答"当时那批数据发去了哪里"。

所以本模块提供的不是一句写在文档里的承诺，而是一份**从活配置反读出来的披露记录**：
`foundation_model_disclosure()` 的每个字段都取自运行时真实配置
（`config/settings.py` 与 `vulnclaw.ai.core` 的任务路由表），配置变了披露跟着变，
不会与代码漂移。`re_attestation()` 拿两次披露做差分，把变更分成"实质 / 非实质"，
只对前者要求重新签署 —— 这就是"模型变更再证明"（re-attestation）在本项目的落地形态。

三条自约束（有意为之，不要绕过）
--------------------------------
1. **密钥永不进披露记录**：`api_key_present` 只有真/假两态，真实 key 一律不流出本模块
   （泄露面最小化，与 `settings.llm_prompt_scrub` 同族思路）。
2. **只报端点主机名，不报路径/查询串**：端点 URL 的 path 段常被当作 token 携带
   （网关私有的 agent id 就在里面），披露只需要"数据发往哪台主机"这一事实。
3. **如实呈现，不粉饰路由**：任务路由表推荐的模型若不在当前模型池内，如实标
   `in_pool=False` 并给出实际会用的回退，绝不假装"会用到推荐模型"。
   这条最容易出错：`AI_TASK_ALLOCATION` 只能覆盖同名 task_type 的字段，
   其余 task_type 永远用内置表；两者与 `AI_MODELS` 池之间没有任何强制一致性。

导入时机（性能约束，实测）
--------------------------
`vulnclaw.ai.core` 顶层 import 链会拉起 dashboard / aiohttp 等重依赖，
实测 import 约 3 秒（2026-10-18）。因此本模块**不在模块顶层** import 它，
只在函数体内延迟 import：CLI 的 `disclosure` 子命令与单元测试都能秒开，
而披露内容依然来自真实路由表而非复制粘贴的常量。
"""
from __future__ import annotations

import hashlib
import inspect
import json
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings

# ---------------------------------------------------------------------------
# Disclosure record schema version. **Increment by +1** if the structure changes —— otherwise historical snapshots cannot be compared with new records
# re_attestation can only report "cannot be compared", which is worse than an error.
# ---------------------------------------------------------------------------
DISCLOSURE_SCHEMA_VERSION = "1"

# Which field changes count as "material" change, must be re-signed and disclosed.
# Criterion: Any change in these fields will change the fact of "where the data goes" or "what the capability depends on".
MATERIAL_FIELDS: Tuple[str, ...] = (
    "provider",
    "api_base_host",
    "model_pool",
    "alias_table",
    "tier_routing",
    "task_routing_pool",
)

_TASK_ROUTING_SOURCE = "vulnclaw.ai.core.TASK_MODEL_MAPPING"


def _host_of(url: str) -> str:
    """只取 URL 的主机名；解析不了就返回空串而不是整条 URL（可能带 token）。"""
    raw = (url or "").strip()
    if not raw:
        return ""
    try:
        parts = urlsplit(raw if "://" in raw else "https://" + raw)
    except ValueError:
        return ""
    return parts.hostname or ""


def _as_dict(raw: Any) -> Dict[str, Any]:
    """配置里所有 dict 类字段都可能是 str（走 field_validator 前的原始 env 文本）。

    `ai_model_configs` / `ai_model_aliases` / `ai_task_allocation` 在 pydantic 校验失败时
    会保持 str 形态落回来；这里统一收口，失败返回空 dict 而不是抛异常 ——
    披露模块**永远要能出结果**，出不来才是事故。
    """
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
        except (TypeError, ValueError):
            logger.warning("[模型披露] 配置项不是合法 JSON，按空表处理: %r", raw[:80])
            return {}
        if isinstance(parsed, dict):
            return dict(parsed)
    return {}


def _in_pool(name: str, pool: List[str]) -> bool:
    return str(name) in pool


def _provider_endpoints() -> List[Dict[str, str]]:
    """列出 `AI_MODEL_CONFIGS` 里声明的每个 provider 段（仅主机名 + 是否有 key）。

    这一层是"数据可能发往哪些主机"的完整清单：`AI_API_BASE` 只是**默认**端点，
    真正按模型分流时 `_resolve_provider_for_models` 会优先取
    `AI_MODEL_CONFIGS[<provider>].base_url`，两者不一致时以 per-provider 段为准
    （历史事故：claude-sonnet-5 若没有专属段就会静默落回智谱 endpoint 报 404）。
    """
    rows: List[Dict[str, str]] = []
    for prov, conf in sorted(_as_dict(settings.ai_model_configs).items()):
        conf_map = _as_dict(conf) if not isinstance(conf, dict) else dict(conf)
        base = str(conf_map.get("base_url", "") or "")
        rows.append({
            "provider": str(prov),
            "api_base_host": _host_of(base),
            "api_key_present": bool(str(conf_map.get("api_key", "") or "").strip()),
        })
    return rows


def _task_routing_rows(pool: List[str]) -> List[Dict[str, Any]]:
    """逐 task_type 给出推荐/回退模型，并标注它们是否真在当前模型池内。

    为什么必须区分"表里写的"和"池里有的"：
    `ModelRouter.get_models_for_task()` 的真实顺序是 recommended → fallback →
    `_get_global_models()`（= 当前 `AI_MODELS` 池），而 `AI_TASK_ALLOCATION`
    只能覆盖**同名 task_type** 的字段。所以只要 `AI_MODELS` 被改窄，绝大多数
    task_type 的 recommended 都不在池内，实际落到全局池 —— 这个事实必须披露，
    否则交付方会以为"分类用的是便宜模型"，实际用的是全局池第一个模型。
    """
    from vulnclaw.ai.core import TASK_MODEL_MAPPING

    rows: List[Dict[str, Any]] = []
    for task_id in sorted(TASK_MODEL_MAPPING):
        conf = TASK_MODEL_MAPPING.get(task_id) or {}
        recommended = [str(m) for m in (conf.get("recommended") or [])]
        fallback = [str(m) for m in (conf.get("fallback") or [])]
        hit = [m for m in recommended if _in_pool(m, pool)]
        if not hit:
            actual = pool[0] if pool else ""
            source = "global_pool"
        elif hit[0] == recommended[0]:
            actual = hit[0]
            source = "recommended"
        else:
            actual = hit[0]
            source = "recommended_substitute"
        rows.append({
            "task_type": task_id,
            "description": str(conf.get("description", "")),
            "recommended": recommended,
            "fallback": fallback,
            "in_pool": [m for m in recommended if _in_pool(m, pool)],
            "model_actually_used": actual,
            "pool_source": source,
        })
    return rows


def _degradation_ladder() -> List[Dict[str, str]]:
    """降级链：AI 不可用时的**每一条**真实退路，按发生顺序列出。

    这些不是设计意图，是代码里真实存在的分支；每条给出触发条件、后果与出处，
    便于在交付评审时逐条核对"AI 掉了会怎样"而不是听一句"有 fallback"。
    """
    return [
        {
            "condition": "AI_MODE=0（显式关闭）",
            "effect": "get_configured_ai_models() 返回空表 ⇒ is_ai_enabled()=False，"
                      "全程不调 AI，只保留规则/引擎判定结果",
            "source": "ai/core.py::get_configured_ai_models / is_ai_enabled",
        },
        {
            "condition": "AI_MODELS 为空且 AI_MODE 未设",
            "effect": "回落 DEFAULT_AI_MODEL_CODES（配置码 1/2/4/5），再经别名表解析",
            "source": "config/settings.py::DEFAULT_AI_MODEL_CODES",
        },
        {
            "condition": "未配置任何可用 API Key",
            "effect": "LLMClient.ask() 抛 ValueError('❌ API Key 未配置')，调用方转本地确定性判定",
            "source": "ai/core.py::LLMClient.ask",
        },
        {
            "condition": "单个模型所属 provider 连续失败达阈值",
            "effect": "熔断器 OPEN，该模型在 OPEN 期间被跳过；冷却后 HALF_OPEN 试探",
            "source": "ai/provider_failover.py::CircuitBreaker / LLMClient.ask",
        },
        {
            "condition": "全部模型被熔断或被加入 _blocked_models",
            "effect": "ask() 抛 RuntimeError('没有可用的模型（所有模型均被屏蔽）')；"
                      "ask_with_failover 在 provider 维度上继续切下一个 provider，"
                      "全切尽则抛 AllProvidersFailedError",
            "source": "ai/core.py::LLMClient.ask / ai/provider_failover.py::ask_with_failover",
        },
        {
            "condition": "Token 预算持续超限",
            "effect": "降级模式把 max_tokens 压到 <=50、temperature 压到 <=0.1；"
                      "连续 >=3 轮收缩无效则抛 BudgetExhaustedError，调用方压缩历史或转本地判定",
            "source": "ai/core.py::TokenBudget.is_degraded / BudgetExhaustedError",
        },
        {
            "condition": "成本熔断触发",
            "effect": "AI_COST_DEGRADE_MODELS 非空 ⇒ 降档到该模型池；为空 ⇒ 直接 ai_mode=0",
            "source": "ai/orchestration/orchestrator.py",
        },
    ]


def _capability_baseline() -> Dict[str, Any]:
    """能力基线：本平台**依赖**与**不委托**模型做的事，写死以便评审逐条核对。

    这是披露里最容易被含糊过去的一节。"用了大模型"本身不是能力说明，
    说明的是"哪些判断的结论会被模型结论覆盖、哪些永远不会"。
    """
    return {
        "delegated_to_foundation_model": [
            "漏洞验证结论的二次判定（verify / nuclei_verify / red_blue_judge）",
            "策略决策与计划生成（strategy_decision / plan）",
            "线索聚类与摘要（clue_analysis / agent_summary）",
            "多模型协商与投票裁决（multi_ai_negotiate / vote_participant）",
            "粗筛与分类（filter / classify）",
        ],
        "never_delegated": [
            "证据采集与原始响应留存 —— 全部由引擎抓取，模型不参与",
            "结论落库与报告排序 —— 模型文本仅作为 finding 字段，不决定存不存在",
            "授权校验（authz 验签）与危险动作判定（danger_guard）—— 纯本地确定性逻辑",
            "工具是否可用的判定 —— 走工具治理清单，不问模型",
        ],
        "prompt_egress_controls": {
            "llm_prompt_scrub": bool(settings.llm_prompt_scrub),
            "note": "开启时在 LLM 请求唯一出口对敏感词做等长掩码；"
                    "掩码保持长度与位置，payload 与安全术语不参与",
        },
    }


def foundation_model_disclosure() -> Dict[str, Any]:
    """返回本次运行的基座模型披露记录（纯读，不联网、不改配置）。

    返回结构（稳定 schema，见 DISCLOSURE_SCHEMA_VERSION）::

        {
          "schema_version", "generated_at",
          "provider", "api_base_host", "api_key_present",
          "provider_endpoints": [ {provider, api_base_host, api_key_present}, ... ],
          "model_pool": [...],              # 实际会用的模型（别名已解析）
          "ai_mode": ...,                   # None=未设置（属启用态）/ 0=纯引擎
          "alias_table": {...},
          "tier_routing": {...},            # 便宜档/昂贵档码表 + 是否开启
          "task_routing": {...},            # 逐 task_type 披露
          "degradation_ladder": [...],      # 降级链
          "capability_baseline": {...},     # 能力基线
        }
    """
    from vulnclaw.ai.core import TASK_MODEL_MAPPING, get_configured_ai_models

    pool = get_configured_ai_models()
    alias_table = _as_dict(settings.ai_model_aliases)
    defaults = {
        "provider": "zhipu",
        "ai_models": ["1", "2", "4", "5"],
        "ai_model_aliases": {"1": "glm-4-flash", "2": "qwen-plus-2025-07-28",
                             "4": "deepseek-ai/DeepSeek-V3.1-Terminus", "5": "glm-4.7"},
        "ai_api_base": "https://open.bigmodel.cn/api/paas/v4/",
    }

    def _sdr(key: str) -> str:
        return str(defaults[key]) + "（默认值，未被 .env 覆盖）"

    disclosure: Dict[str, Any] = {
        "schema_version": DISCLOSURE_SCHEMA_VERSION,
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "provider": str(settings.ai_provider or defaults["provider"]),
        "api_base_host": _host_of(settings.ai_api_base),
        "api_key_present": bool(str(settings.ai_api_key or "").strip()),
        "provider_endpoints": _provider_endpoints(),
        "model_pool": list(pool),
        "ai_mode": settings.ai_mode,
        "ai_enabled": bool(pool),
        "alias_table": alias_table,
        "default_alias_table": defaults["ai_model_aliases"],
        "tier_routing": {
            "enabled": bool(settings.model_tier_routing),
            "cheap_codes": [str(c) for c in (settings.tier_cheap_codes or [])],
            "expensive_codes": [str(c) for c in (settings.tier_expensive_codes or [])],
            "cheap_models": [alias_table.get(str(c), str(c))
                             for c in (settings.tier_cheap_codes or [])],
            "expensive_models": [alias_table.get(str(c), str(c))
                                 for c in (settings.tier_expensive_codes or [])],
            "note": "TIER_CHEAP_CODES/TIER_EXPENSIBLE_CODES 是**配置码**；"
                    "MODEL_TIER_ROUTING 需显式置 0 才真正关闭（默认开）",
        },
        "task_routing": {
            "source": _TASK_ROUTING_SOURCE,
            "task_types": sorted(TASK_MODEL_MAPPING.keys()),
            "rows": _task_routing_rows(pool),
            "override_rule": "AI_TASK_ALLOCATION 只覆盖**同名 task_type** 的字段，"
                             "其余 task_type 永远用内置表",
        },
        "degradation_ladder": _degradation_ladder(),
        "capability_baseline": _capability_baseline(),
        "defaults_for_reference": {
            "ai_provider": _sdr("provider"),
            "ai_models": defaults["ai_models"],
            "ai_api_base": defaults["ai_api_base"],
        },
    }

    # Deviation from default values is listed separately: The delivery review most wants to see is "where your machine differs from the documentation".
    drifted = []
    if disclosure["api_base_host"] != _host_of(defaults["ai_api_base"]):
        drifted.append("AI_API_BASE")
    if list(pool) != [alias_table.get(str(c), str(c))
                      for c in settings.DEFAULT_AI_MODEL_CODES]:
        drifted.append("AI_MODELS/AI_MODE")
    if not disclosure["api_key_present"]:
        drifted.append("AI_API_KEY 未配置")
    disclosure["deviates_from_defaults"] = drifted
    return disclosure


def _canonical(d: Dict[str, Any]) -> str:
    """规范化 JSON：键排序、去 None、去掉时间戳 —— 保证"配置没变 ⇒ 指纹不变"。"""
    trimmed = {k: v for k, v in d.items() if k != "generated_at" and v is not None}
    return json.dumps(trimmed, ensure_ascii=False, sort_keys=True, default=str)


def disclosure_fingerprint(d: Optional[Dict[str, Any]] = None) -> str:
    """对披露记录取 sha256 指纹。

    用途：把"这次披露是什么"压缩成一个可比较的值，存进快照文件；
    下次运行时同指纹 ⇒ 配置未变，无需重新披露；不同指纹 ⇒ 走 re_attestation。
    """
    record = d if d is not None else foundation_model_disclosure()
    return hashlib.sha256(_canonical(record).encode("utf-8")).hexdigest()


def re_attestation(previous: Dict[str, Any], current: Dict[str, Any]) -> Dict[str, Any]:
    """模型变更再证明：比较两次披露，判定是否需要重新签署。

    返回::

        {
          "changed": bool,
          "material": bool,            # 是否属于必须重新签署的实质变更
          "changed_fields": [...],
          "material_fields": [...],
          "diffs": {field: {"before": ..., "after": ...}},   # 仅实质字段
          "previous_fingerprint", "current_fingerprint",
        }

    为什么不比对整个 JSON 直接判"变了"：`generated_at` 每秒都不同，
    `description` 文案调整也不改变事实。把"事实字段"（MATERIAL_FIELDS）与
    "叙述字段"分开，才能让"要不要重新签"这个问题有确定答案，
    而不是靠人肉 diff 一份每天都在变的报告。
    """
    prev_fp = disclosure_fingerprint(previous)
    cur_fp = disclosure_fingerprint(current)
    if prev_fp == cur_fp:
        return {
            "changed": False,
            "material": False,
            "changed_fields": [],
            "material_fields": [],
            "diffs": {},
            "previous_fingerprint": prev_fp,
            "current_fingerprint": cur_fp,
            "verdict": "配置指纹未变，无需重新签署披露",
        }

    keys = sorted(set(previous) | set(current))
    changed = [k for k in keys if previous.get(k) != current.get(k)]
    material_fields = [k for k in changed if k in MATERIAL_FIELDS]
    diffs = {k: {"before": previous.get(k), "after": current.get(k)}
             for k in material_fields}
    return {
        "changed": True,
        "material": bool(material_fields),
        "changed_fields": changed,
        "material_fields": material_fields,
        "non_material_fields": [k for k in changed if k not in MATERIAL_FIELDS],
        "diffs": diffs,
        "previous_fingerprint": prev_fp,
        "current_fingerprint": cur_fp,
        "verdict": ("实质变更：须重新出具披露并重新签署（字段 " + ", ".join(material_fields) + "）")
                   if material_fields else
                   ("非实质变更：仅叙述/时间字段变化（" + ", ".join(changed) + "），"
                    "记录留档即可，无需重新签署"),
    }


def build_attestation_receipt(
    previous: Dict[str, Any],
    current: Dict[str, Any],
    verdict: Dict[str, Any],
    secret: str = "",
) -> Dict[str, Any]:
    """把一次再证明判定铸成防篡改凭证（复用 core/audit_receipt 的 hash chain）。

    为什么借用审计凭证链而不是自己写个 md5：销毁证明（TP-016）与模型变更再证明
    （TP-022）是同一类需求 —— "过了一段时间要能证明当时判定确实是这样"，
    凭证链是项目里已有的、已被测试覆盖的单一实现，复用它才能避免第二套弱实现。
    """
    from vulnclaw.core.audit_receipt import build_receipt_chain

    records = [
        {"field": "previous_fingerprint", "value": verdict.get("previous_fingerprint")},
        {"field": "current_fingerprint", "value": verdict.get("current_fingerprint")},
        {"field": "material", "value": bool(verdict.get("material"))},
        {"field": "material_fields", "value": list(verdict.get("material_fields") or [])},
        {"field": "diffs", "value": verdict.get("diffs") or {}},
    ]
    meta = {
        "kind": "model_re_attestation",
        "schema_version": DISCLOSURE_SCHEMA_VERSION,
        "verdict": verdict.get("verdict", ""),
        "model_pool": current.get("model_pool"),
        "provider": current.get("provider"),
        "api_base_host": current.get("api_base_host"),
    }
    return build_receipt_chain(records, meta=meta, secret=secret)


def disclosure_source_locations() -> Dict[str, int]:
    """给出披露所依赖的**真实行号**（运行期反射取得，不写死）。

    交付文档里引用行号会随代码漂移变成谎言；这里用 `inspect` 在运行时取真值，
    让文档表格可以由本函数生成的输出直接填，避免"文档说 1652、代码已在 1680"。
    """
    from vulnclaw.ai.core import LLMClient, get_configured_ai_models, is_ai_enabled
    from vulnclaw.ai.provider_failover import CircuitBreaker

    targets = {
        "ai/core.py::get_configured_ai_models": get_configured_ai_models,
        "ai/core.py::is_ai_enabled": is_ai_enabled,
        "ai/core.py::LLMClient.ask": LLMClient.ask,
        "ai/provider_failover.py::CircuitBreaker": CircuitBreaker,
        "core/model_disclosure.py::foundation_model_disclosure":
            foundation_model_disclosure,
        "core/model_disclosure.py::re_attestation": re_attestation,
    }
    out: Dict[str, int] = {}
    for label, fn in targets.items():
        try:
            out[label] = inspect.getsourcelines(fn)[1]
        except (OSError, TypeError) as exc:
            logger.warning("[模型披露] 取不到 %s 的行号: %s", label, exc)
    return out
