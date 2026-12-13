#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors. AGPL-3.0-or-later.

"""AI 动态引擎调度——开局规划层（engine_plan，2026-12-06）。

定位：recon 结束后、taskgen 开始前的「处方单」生成器。分层决策：

  (1) 确定性层：brief 指纹（tech_stack/waf_detected/forms/ports）→ 引擎路由表；
  (2) AI 层：ai_three_layer 开启时 LLM 复核确定性计划（单次调用，失败回退 (1)）；
  (3) 规则兜底：PRIORITY_P0 永不 disable（漏报防线）；enable 建议只在该引擎
      已在 orchestrator.engines 里时生效（不越 profile 白名单扩容）。

apply_engine_plan 是唯一执行口：对 self.engines 做过滤 + engine_reachability
逐引擎登记 expected_disabled（source=engine_plan），保证「声明 → 调度」单一口径。

纪律：全部函数永不抛异常；开关关闭 / 失败 → 返回空计划 = 不过滤（等价现状）。
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from vulnclaw.core.logger import logger
from vulnclaw.core.scan_profiles import PRIORITY_P0
from vulnclaw.core.settings import settings

# 技术栈 → 推荐引擎族（键对 brief["tech_stack"] 每项 lower 子串匹配）。
_TECH_ROUTES: Dict[str, tuple] = {
    "wordpress": ("wp_enum", "xmlrpc", "component", "auth_enumeration"),
    "php": ("file_upload", "lfi", "ssti", "component"),
    "java": ("deserialization", "fastjson_deserialization", "log4shell",
             "shiro_rememberme", "spring4shell"),
    "spring": ("deserialization", "fastjson_deserialization", "log4shell",
               "shiro_rememberme", "actuator"),
    "tomcat": ("deserialization", "spring4shell", "backup_file_leak"),
    "django": ("ssti", "idor", "api_security"),
    "flask": ("ssti", "idor"),
    "node": ("prototype_pollution", "graphql", "nosql"),
    "express": ("prototype_pollution", "nosql"),
    "graphql": ("graphql", "graphql_introspection"),
    "asp.net": ("deserialization", "file_upload"),
    "thinkphp": ("ssti", "cmdi"),
    "struts": ("struts2_ognl", "deserialization"),
}

# WAF 指纹 → 建议禁用的高噪音引擎族（仅当命中且该引擎不在 P0）。
# 语义：被 WAF 硬拦的引擎继续跑只产生 403 噪音与请求浪费——降噪不是漏报（P0 兜底）。
_WAF_DOWNGRADE: Dict[str, tuple] = {
    "cloudflare": ("backup_file_leak", "source_code_leak", "dirsearch",
                   "path_brute", "backup_leak"),
    "aliyun": ("backup_file_leak", "source_code_leak", "dirsearch"),
    "tencent": ("backup_file_leak", "source_code_leak", "dirsearch"),
    "waf": ("backup_file_leak", "source_code_leak", "dirsearch"),
}

# 无表单且无参数形态 → 认证爆破类引擎大概率空转（无登录面可打）。
_AUTH_ENUM_CANDIDATES = ("auth_enumeration", "weak_credential", "password_reset")

# 2026-12-09 施工⑤（R151）：指纹不可见引擎族——目标特征对 recon 不可见
# （POST-only / 不进首页 HTML/JS），按指纹裁剪必误杀。豁免 ai_plan 与
# bandit_dormant 两路裁剪；P0 兜底闸门之外的第二层漏报防线。
# 2026-12-13 r14j（r14f 复扫回归）：厂商探针引擎同属指纹不可见族——
# fastjson/shiro 漏洞特征只进 POST 探针不进首页 HTML/JS，recon 指纹
# 看不见 ⇒ LLM 开局规划按指纹裁剪必误杀（r14f 实测 fastjson C1→C0、
# shiro H8→H1；bandit hits>0 排除 bandit_dormant 根因）。注册名以引擎
# 注册表为准：fastjson_deserialization / shiro_rememberme。
FINGERPRINT_INVISIBLE_ENGINES: frozenset = frozenset({
    "llm_injection", "llm_agent_injection",
    "fastjson_deserialization", "shiro_rememberme",
})


def _lower_list(values: Any) -> List[str]:
    try:
        return [str(v).lower() for v in (values or []) if v]
    except Exception:  # noqa: BLE001 - 容错路径
        return []


def fingerprint_routes(brief: Optional[Dict]) -> Dict[str, List[str]]:
    """确定性层：brief 指纹 → {"enable": [...], "disable": [...]}（引擎名列表）。

    纯函数，无 IO；输入为空返回空路由（不是空计划——由 build_engine_plan 决定兜底）。
    """
    enable: List[str] = []
    disable: List[str] = []
    try:
        # 空 brief（未侦察/None）→ 不决策（返回空路由 = 不过滤，等价现状）。
        if not brief or not (
            (brief or {}).get("tech_stack")
            or (brief or {}).get("waf_detected")
            or (brief or {}).get("forms")
        ):
            return {"enable": [], "disable": []}
        techs = _lower_list((brief or {}).get("tech_stack"))
        for tech in techs:
            for key, engines in _TECH_ROUTES.items():
                if key in tech:
                    enable.extend(engines)
        waf = str((brief or {}).get("waf_detected") or "").lower()
        if waf:
            for key, engines in _WAF_DOWNGRADE.items():
                if key in waf:
                    disable.extend(engines)
        forms = (brief or {}).get("forms") or []
        # 指纹明确路由出认证面（enable 含 auth_enumeration）时不套用无表单规则。
        if not forms and "auth_enumeration" not in set(enable):
            # 无登录面 → 认证爆破类空转（P0 不受影响；有 WAF 时同样只降不砍 P0）。
            disable.extend(_AUTH_ENUM_CANDIDATES)
    except Exception as exc:  # noqa: BLE001 - 容错路径，绝不抛
        logger.debug(f"[EnginePlan] 指纹路由失败（回退空路由）: {exc}")
        return {"enable": [], "disable": []}
    seen: set = set()
    out_enable = [e for e in enable if not (e in seen or seen.add(e))]
    # enable 与 disable 冲突时 enable 胜出（指纹明确建议的引擎不被无表单规则误砍）。
    disable = [e for e in disable if e not in set(out_enable)]
    seen2: set = set()
    out_disable = [e for e in disable if not (e in seen2 or seen2.add(e))]
    return {"enable": out_enable, "disable": out_disable}



# bandit 空转经验消费（2026-12-06 Round11）：跨扫描 RL 统计（v2 可迁移键）→
# 「哪些引擎对我这类技术栈持续空转」→ 开局 disable 提名（reason=bandit_dormant）。
# 只读落盘 stats JSON，不实例化 ContextualBandit（零耦合、零写路径）；
# P0 引擎永不提名（漏报防线与 fingerprint_routes 同源，尾部闸门再兜一层）。
def _bandit_v2_engine_agg(brief: Optional[Dict], known: set) -> Dict[str, List[int]]:
    """bandit v2 落盘经验 → 按引擎聚合 [hits, fails]（Round19 抽公共）。

    与 _bandit_dormant_engines 同一匹配规则：v2 键 + 技术栈匹配
    （brief 有栈只认匹配栈与空栈全局经验，无栈只认空栈全局经验）；
    读取失败返回空 dict（fail-soft）。
    """
    agg: Dict[str, List[int]] = {}
    try:
        if not settings.rl_bandit_enabled:
            return agg
        path_s = str(settings.rl_bandit_state_path or "")
        if not path_s:
            return agg
        import json as _json
        from pathlib import Path as _Path
        data = _json.loads(_Path(path_s).read_text(encoding="utf-8"))
        stats = data.get("stats") or {}
        if not isinstance(stats, dict) or not stats:
            return agg
        brief_techs = {
            str(t).strip().lower()
            for t in ((brief or {}).get("tech_stack") or [])
            if str(t).strip()
        }
        for k, st in stats.items():
            if not isinstance(st, dict):
                continue
            parts = str(k).split("|")
            if len(parts) < 5 or parts[0] != "v2":
                continue  # v1 键含 target 不可迁移，不参与开局决策
            _tech, _eng = parts[1].strip().lower(), parts[3].strip()
            if not _eng or _eng not in known:
                continue
            if brief_techs:
                # Round32：键 tech 段做词元交叉匹配——存量键可能是 Server 原文
                # （'basehttp/0.6 python/3.14.6'），全等匹配永远 False。
                # 键段拆词后任一词元 ∈ brief_techs 即视为匹配；brief_techs 词元
                # 出现在键段同样成立（nginx 1.24 → 'nginx'）。交叉才治噪音。
                _key_tokens = {t for t in _tech.replace('(', ' ').replace(')', ' ').split() if t}
                _matched = any((
                    (_kt and (_kt in brief_techs or any(_kt in _bt or _bt in _kt for _bt in brief_techs)))
                    for _kt in _key_tokens
                ))
                if _tech and not _matched:
                    continue
            elif _tech:
                continue
            _h, _f = int(st.get("hits", 0) or 0), int(st.get("fails", 0) or 0)
            _a = agg.setdefault(_eng, [0, 0])
            _a[0] += _h
            _a[1] += _f
    except Exception as exc:  # noqa: BLE001 - 经验读取失败不阻断开局规划
        logger.debug(f"[EnginePlan] bandit 经验聚合失败（忽略）: {exc}")
    return agg

def _bandit_dormant_engines(brief: Optional[Dict], known: set, enable_set: Optional[set] = None) -> List[Dict[str, Any]]:
    """brief 技术栈 → bandit v2 落盘经验 → 持续空转的非 P0 引擎提名列表。

    空转判定：同引擎（技术栈匹配或全局无栈经验）累计样本 hits+fails >=
    settings.engine_plan_bandit_min_samples 且 hits == 0 —— Thompson 采样会
    持续压低该组合优先级，但仍占调度位与请求预算；开局直接裁掉更省。
    brief 无技术栈时只认 tech 段为空的全局经验（避免跨栈误判）。
    """
    out: List[Dict[str, Any]] = []
    try:
        if not settings.rl_bandit_enabled:
            return out
        min_samples = int(settings.engine_plan_bandit_min_samples or 12)
        agg = _bandit_v2_engine_agg(brief, known)
        for _eng, (_h, _f) in agg.items():
            _n = _h + _f
            if _n >= min_samples and _h == 0 and _eng not in PRIORITY_P0 \
                    and _eng not in FINGERPRINT_INVISIBLE_ENGINES \
                    and not (enable_set and _eng in enable_set):  # enable 胜出：指纹强信号推荐优先；施工⑤豁免指纹不可见族于空转统计
                logger.info(
                    f"[EnginePlan] bandit 经验：{_eng} 在该技术栈累计 {_n} 样本零命中"
                    f"→ 开局裁剪（bandit_dormant）"
                )
                out.append({"engine": _eng, "reason": "bandit_dormant"})
    except Exception as exc:  # noqa: BLE001 - 经验读取失败不阻断开局规划
        logger.debug(f"[EnginePlan] bandit 空转经验读取失败（忽略）: {exc}")
    return out

def _bandit_productive_engines(brief: Optional[Dict], known: set, top: int = 8) -> List[Dict[str, Any]]:
    """bandit v2 落盘经验 → 有产出引擎（hits>0）按 hits 降序 top N（Round19）。

    供 AI 层开局提词：LLM 看到「这类技术栈下哪些引擎历史上真出过活」，
    enable 提名更贴真实产出而非纯指纹猜测。只读，fail-soft 返回空列表。
    """
    try:
        if not settings.rl_bandit_enabled:
            return []
        agg = _bandit_v2_engine_agg(brief, known)
        # 提词不是裁剪：P0 引擎经验同样有价值（最高产出的往往正是 P0），
        # 不设 PRIORITY_P0 过滤——P0 兜底闸门只拦 disable，不影响 prompt 提词。
        rows = [
            {"engine": _eng, "hits": _h, "fails": _f,
             "hit_rate": round(_h / (_h + _f), 2) if (_h + _f) > 0 else 0.0}
            for _eng, (_h, _f) in agg.items()
            if _h > 0
        ]
        rows.sort(key=lambda r: -int(r["hits"]))
        return rows[:max(1, int(top))]
    except Exception as exc:  # noqa: BLE001 - 经验读取失败不阻断开局规划
        logger.debug(f"[EnginePlan] bandit 产出经验读取失败（忽略）: {exc}")
        return []

async def build_engine_plan(brief: Optional[Dict], engine_names: List[str],
                            profile_name: str = "") -> Dict[str, Any]:
    """开局规划主入口：确定性路由 + AI 复核（可选）+ P0 兜底 → 计划 dict。

    返回 {"enable": [...], "disable": [{"engine", "reason"}...], "source": str}。
    引擎名不在 engine_names 里的建议一律剔除（不越 profile 白名单）。
    AI 层关闭（显式 AI_THREE_LAYER=false）/ LLM 不可用 / 解析失败 → source=heuristic（等价现状不衰减）。
    """
    known = {str(n) for n in (engine_names or [])}
    routes = fingerprint_routes(brief)
    enable = [e for e in routes.get("enable", []) if e in known]
    disable = [
        {"engine": e, "reason": "fingerprint_route"}
        for e in routes.get("disable", []) if e in known
    ]
    # 哨兵上行通道（2026-12-06 Round6）：recon 阶段 _read_response 已喂数 waf_sentinel，
    # 目标 host 若已 degraded（开局探针就被硬拦），把高噪音引擎族全量并入 disable。
    # 覆盖"recon 没探到 WAF 指纹但响应特征已暴露拦截"的场景；P0 兜底在函数尾部，
    # 此处只降非 P0——与 fingerprint_routes 的 _WAF_DOWNGRADE 同一引擎名单。
    try:
        from vulnclaw.core.waf_sentinel import host_status as _ws_host_status
        _ws_host = str((brief or {}).get("domain") or "").lower()
        if _ws_host:
            _ws_st = _ws_host_status(_ws_host)
            if _ws_st.get("state") == "degraded":
                logger.info(
                    f"[EnginePlan] WAF 哨兵降级态（ratio={_ws_st.get('ratio')}）"
                    f"→ 开局规划裁剪高噪音引擎族"
                )
                disable.extend(
                    {"engine": e, "reason": "waf_sentinel_degraded"}
                    for fam in _WAF_DOWNGRADE.values() for e in fam
                    if e in known
                )
    except Exception as exc:  # noqa: BLE001 - 容错路径，绝不抛
        logger.debug(f"[EnginePlan] 哨兵联动失败（忽略）: {exc}")
    # bandit 空转经验（Round11）：跨扫描 RL 统计 → 持续空转的非 P0 引擎开局裁剪。
    try:
        disable.extend(
            _bandit_dormant_engines(brief, known, set(enable))
        )
    except Exception as exc:  # noqa: BLE001 - 经验消费失败不阻断开局规划
        logger.debug(f"[EnginePlan] bandit 联动失败（忽略）: {exc}")
    seen_wsd: set = set()
    dedup_disable: List[Dict[str, Any]] = []
    for d in disable:
        _e = d.get("engine")
        if _e not in seen_wsd:
            seen_wsd.add(_e)
            dedup_disable.append(d)
    plan: Dict[str, Any] = {"enable": enable, "disable": dedup_disable,
                            "source": "heuristic"}
    # AI 层（可选增强）：仅在开关开启时单次调用；失败静默回退确定性结果。
    try:
        from vulnclaw.ai.orchestration.decision_layers import three_layer_enabled
        if not three_layer_enabled():
            return plan
        from vulnclaw.ai.core import get_llm_client
        client = get_llm_client()
        if client is None or not hasattr(client, "ask"):
            return plan
        import json as _json

        tech = ", ".join(_lower_list((brief or {}).get("tech_stack"))[:8]) or "未知"
        waf = str((brief or {}).get("waf_detected") or "无")
        # 哨兵实时状态喂给 AI 层：降级态下 LLM 应倾向砍高噪音引擎。
        try:
            from vulnclaw.core.waf_sentinel import host_status as _ws_hs2
            _ws_host2 = str((brief or {}).get("domain") or "").lower()
            _ws_state2 = "未知"
            if _ws_host2:
                _ws_state2 = str(_ws_hs2(_ws_host2).get("state") or "未知")
        except Exception:  # noqa: BLE001 - bandit 提词失败 fail-soft，状态回退"未知"不阻断引擎计划
            _ws_state2 = "未知"
        # bandit 历史产出提词（Round19）：有产出引擎喂给 AI 层，enable 提名贴真实产出
        try:
            _prod_rows = _bandit_productive_engines(brief or {}, known)
            _prod_str = ", ".join(
                f"{r['engine']}(hits={r['hits']},fails={r.get('fails', 0)},rate={r.get('hit_rate', 0)})"
                for r in _prod_rows
            ) or "暂无"
        except Exception:  # noqa: BLE001 - bandit 产出提词失败 fail-soft，回退"暂无"不阻断调度提示词
            _prod_str = "暂无"
        # bandit 空转警示（Round21）：确定性层已裁的 dormant 引擎告知 LLM，
        # AI 补提 enable 属知情覆盖而非盲提（零额外读盘，直接筛 disable 条目）。
        _dorm_names = [
            d.get("engine") for d in (plan.get("disable") or [])
            if isinstance(d, dict) and d.get("reason") == "bandit_dormant"
        ]
        _dorm_str = ", ".join(sorted(n for n in _dorm_names if n)) or "暂无"
        # 栈级喂养深度画像（Round61）：LLM 只见 top8 产出引擎名，感知不到本栈
        # 累计任务量——老站点（几百次经验）与冷启动站点（零样本）应采取不同
        # 提名策略。数据复用 _prod_rows 背后的聚合（零额外读盘）。
        try:
            _prof_agg = _bandit_v2_engine_agg(brief or {}, known)
            if not _prof_agg:
                _prof_str = "暂无"
            else:
                _prof_e = len(_prof_agg)
                _prof_t = sum(int(v[0]) + int(v[1]) for v in _prof_agg.values())
                _prof_h = sum(int(v[0]) for v in _prof_agg.values())
                _prof_str = f"引擎数={_prof_e},任务数={_prof_t},命中数={_prof_h}"
        except Exception:  # noqa: BLE001 - bandit 聚合提词失败 fail-soft，回退"暂无"不阻断调度提示词
            _prof_str = "暂无"
        known_str = ", ".join(sorted(known))
        prompt = (
            "你是渗透测试引擎调度器。根据目标指纹从候选引擎中挑选本轮最值得启用的"
            "引擎（最多 12 个）与明确无用的引擎（最多 8 个）。"
            "候选引擎列表: " + known_str + " | "
            "技术栈: " + tech + " | WAF: " + waf
            + " | WAF哨兵实时状态: " + _ws_state2
            + " | bandit历史产出(引擎(hits)): " + _prod_str
            + " | bandit栈级画像(本栈累计): " + _prof_str
            + " | bandit空转警示(已开局裁剪,启用需谨慎): " + _dorm_str + " | "
            '只输出 JSON: {"enable": ["engine"], "disable": ["engine"]}'
        )
        raw = await client.ask(prompt, system="只输出 JSON。", temperature=0.1,
                               max_tokens=300, task_type="filter",
                               usage_site="engine-plan:bootstrap")
        if isinstance(raw, dict):
            raw = raw.get("text") or raw.get("content") or raw.get("answer") or ""
        import re as _re

        m = _re.search(r"\{.*\}", str(raw or ""), _re.S)
        if not m:
            return plan
        data = _json.loads(m.group(0))
        ai_enable = [str(e) for e in (data.get("enable") or []) if str(e) in known]
        ai_disable = [str(e) for e in (data.get("disable") or []) if str(e) in known]
        merged_enable = list(dict.fromkeys(enable + ai_enable))
        ai_dis_set = set(ai_disable) - set(merged_enable)
        merged_disable = list(disable)
        seen3: set = set()
        for e in merged_disable:
            seen3.add(e.get("engine"))
        for e in ai_dis_set:
            if e not in seen3:
                merged_disable.append({"engine": e, "reason": "ai_plan"})
        plan = {"enable": merged_enable, "disable": merged_disable,
                "source": "llm+heuristic"}
    except Exception as exc:  # noqa: BLE001 - AI 层失败回退确定性计划
        logger.warning(f"[EnginePlan] AI 层失败（回退确定性计划）: {exc}")
    # P0 兜底（最后闸门）：任何来源的 disable 都不允许砍 P0。
    # enable-wins 终局闸门：最终计划内 enable 与 disable 不得相交
    # （确定性层各来源已各自过滤，这里统一兜 AI 层补提 enable 与确定性 disable 的交集）。
    _final_enable = set(plan.get("enable") or [])
    # 2026-12-09 施工⑤（R151 dig 报告 P0-1）：指纹不可见引擎族豁免。
    # LLM 端点是 POST-only + 不进首页 HTML/JS（/api/chat /api/agent 实证），
    # recon 指纹永远「看不见」⇒ AI 层按指纹裁剪必误杀（R32/R151 两轮实测
    # llm_injection/llm_agent_injection 被裁成零调用，而 /api/chat 探针
    # 实锤可命中）。同理 immuniweb 型 POST-only 家族一律不进指纹裁剪池。
    # r14f 复扫回归（2026-12-13 r14j）：厂商探针 fastjson_deserialization /
    # shiro_rememberme 同属指纹不可见族（fastjson C1→C0、shiro H8→H1，
    # bandit hits>0 排除 dormant 根因），随豁免表一并豁免。
    plan["disable"] = [
        d for d in plan.get("disable", [])
        if isinstance(d, dict)
        and d.get("engine") not in PRIORITY_P0
        and d.get("engine") not in _final_enable
        and d.get("engine") not in FINGERPRINT_INVISIBLE_ENGINES
    ]
    return plan


def apply_engine_plan(orchestrator: Any, plan: Optional[Dict]) -> int:
    """执行口：按计划过滤 orchestrator.engines，并登记 reachability。

    P0 引擎永不剔除；剔除数写入日志；任何异常返回 0（不过滤 = 等价现状）。
    返回实际剔除的引擎数。
    """
    try:
        if not plan:
            return 0
        disable_names = {
            str(d.get("engine")) for d in (plan.get("disable") or [])
            if isinstance(d, dict) and d.get("engine")
        }
        if not disable_names:
            return 0
        engines = list(getattr(orchestrator, "engines", None) or [])
        if not engines:
            return 0
        keep: List[Any] = []
        dropped: List[str] = []
        for e in engines:
            name = str(getattr(e, "name", "") or "")
            if name and name in disable_names and name not in PRIORITY_P0:
                dropped.append(name)
                continue
            keep.append(e)
        if not dropped:
            return 0
        if not keep:
            logger.warning("[EnginePlan] 计划将剔除全部引擎，保守回退不过滤")
            return 0
        orchestrator.engines = keep
        orchestrator.engine_map = {getattr(e, "name", ""): e for e in keep}
        try:
            from vulnclaw.core.engine_reachability import (
                STATE_EXPECTED_DISABLED,
                record as _record_reachability,
            )
            for name in dropped:
                _record_reachability(
                    name, STATE_EXPECTED_DISABLED,
                    reason="AI 开局规划裁剪（engine_plan）",
                    source="engine_plan",
                )
        except Exception:  # noqa: BLE001 - 登记失败不影响过滤
            pass
        logger.info(
            f"   [EnginePlan] 开局规划生效（source={plan.get('source')}）："
            f"裁剪 {len(dropped)} 个引擎 {sorted(dropped)}"
        )
        return len(dropped)
    except Exception as exc:  # noqa: BLE001 - 编排容错路径
        logger.debug(f"[EnginePlan] apply 失败（不过滤）: {exc}")
        return 0


async def build_midwave_plan(
    deferred: int,
    sentinel_hosts: Dict[str, Dict[str, Any]],
    pending_engine_counts: Dict[str, int],
    engine_names: List[str],
) -> Dict[str, Any]:
    """中途换阵计划（midwave，2026-12-06 Round9）：drain 补跑轮前的 AI 复评。

    与 build_engine_plan（开局）互补：这里消费的是**运行中**证据——
    WAF 哨兵 defer 计数、degraded host 实时 ratio、pending 队列引擎分布。

    分层：
      (1) 确定性兜底：_WAF_DOWNGRADE 全族 ∩ 实际存在的引擎 ∩ 非 P0 —— 永远生效；
      (2) AI 增强（ai_three_layer 开启时单次 LLM 调用）：在确定性集合之外，
          LLM 可再提名 pending 中的非 P0 引擎进 cull（不越权：只能砍 pending
          里真实存在且非 P0 的引擎）；LLM 失败/关闭 → 纯 (1)。

    返回 {"cull": [...引擎名], "source": str}；永不抛异常。
    """
    known = {str(n) for n in (engine_names or [])}
    in_pending = {str(k) for k in (pending_engine_counts or {}).keys()
                  if int(pending_engine_counts.get(k, 0) or 0) > 0}
    # (1) 确定性兜底：降级引擎族（剔 P0、只砍真实存在且仍在队列里的）
    cull: List[str] = []
    for fam in _WAF_DOWNGRADE.values():
        for e in fam:
            if e in known and e in in_pending and e not in PRIORITY_P0 and e not in cull:
                cull.append(e)
    source = "heuristic"
    # (2) AI 增强：单次调用，失败静默回退确定性集
    try:
        from vulnclaw.ai.orchestration.decision_layers import three_layer_enabled
        if not three_layer_enabled() or not sentinel_hosts:
            return {"cull": cull, "source": source}
        from vulnclaw.ai.core import get_llm_client
        client = get_llm_client()
        if client is None or not hasattr(client, "ask"):
            return {"cull": cull, "source": source}
        import json as _json

        host_bits = "; ".join(
            f"{h}:ratio={v.get('ratio')},hits={v.get('hits')}"
            for h, v in list(sentinel_hosts.items())[:3]
        ) or "未知"
        pend_bits = ", ".join(
            f"{e}(x{n})" for e, n in sorted((pending_engine_counts or {}).items(),
                                            key=lambda kv: -int(kv[1] or 0))[:15]
        ) or "空"
        cull_bits = ", ".join(cull) or "无"
        # bandit 空转警示（Round22）：全局空栈经验（tech 无关的空转统计跨目标
        # 成立）喂给中途换阵 LLM——高噪音低产出提名有历史数据支撑。
        try:
            _mw_dorm = _bandit_dormant_engines({"tech_stack": []}, known, None)
            _mw_dorm_bits = ", ".join(r["engine"] for r in _mw_dorm) or "暂无"
        except Exception:  # noqa: BLE001 - 中途换阵 dormant 提词失败 fail-soft，回退"暂无"
            _mw_dorm_bits = "暂无"
        try:
            _mw_prod = _bandit_productive_engines({"tech_stack": []}, known)
            _mw_prod_bits = ", ".join(
                f"{r['engine']}(hits={r['hits']},fails={r.get('fails', 0)},rate={r.get('hit_rate', 0)})" for r in _mw_prod
            ) or "暂无"
        except Exception:  # noqa: BLE001 - 中途换阵产出提词失败 fail-soft，回退"暂无"
            _mw_prod_bits = "暂无"
        try:
            _mw_prof = _bandit_v2_engine_agg({"tech_stack": []}, known)
            if not _mw_prof:
                _mw_prof_str = "暂无"
            else:
                _mw_prof_str = f"引擎数={len(_mw_prof)},任务数={sum(int(v[0]) + int(v[1]) for v in _mw_prof.values())},命中数={sum(int(v[0]) for v in _mw_prof.values())}"
        except Exception:  # noqa: BLE001 - 中途换阵聚合提词失败 fail-soft，回退"暂无"
            _mw_prof_str = "暂无"
        prompt = (
            "你是渗透测试中途调度器。第一轮扫描触发 WAF 拦截（哨兵 defer 记录 "
            + str(int(deferred or 0)) + " 次），降级 host 状态: " + host_bits
            + " | 剩余任务引擎分布: " + pend_bits
            + " | 确定性规则已决定砍掉: " + cull_bits
            + " | bandit历史空转(零产出引擎,砍之有据): " + _mw_dorm_bits
            + " | bandit历史产出(有产出引擎,砍前谨慎): " + _mw_prod_bits
            + " | bandit全局画像(累计): " + _mw_prof_str
            + "。从剩余引擎分布中提名还值得砍的引擎（高噪音低产出优先；"
            "不要提名上面已决定砍的；最多 5 个；没有就输出空列表；"
            "提名必须用纯引擎名，禁止携带括号或数量后缀）。"
            '只输出 JSON: {"extra_cull": ["engine"]}'
        )
        raw_resp = await client.ask(prompt, system="只输出 JSON。", temperature=0.1,
                                    max_tokens=150, task_type="filter",
                                    usage_site="engine-plan:midwave")
        if isinstance(raw_resp, dict):
            raw_resp = (raw_resp.get("text") or raw_resp.get("content")
                        or raw_resp.get("answer") or "")
        import re as _re

        m = _re.search(r"\{.*\}", str(raw_resp or ""), _re.S)
        if not m:
            return {"cull": cull, "source": source}
        data = _json.loads(m.group(0))
        import re as _re2

        def _clean_name(v: Any) -> str:
            # LLM 偶尔返回 "engine(x12)" / "enginex12" 形式——剥掉数量后缀再校验
            s = str(v).strip().strip('"\'')
            s = _re2.sub(r"\(x\d+\)$", "", s)
            s = _re2.sub(r"x\d+$", "", s)
            return s.strip()

        extra = []
        for e in (data.get("extra_cull") or []):
            _en = _clean_name(e)
            if _en and _en in in_pending and _en in known \
                    and _en not in PRIORITY_P0 and _en not in cull:
                extra.append(_en)
        if extra:
            cull.extend(extra)
            source = "llm+heuristic"
            logger.info(f"[EnginePlan] 中途换阵 AI 提名追加砍除: {extra}")
    except Exception as exc:  # noqa: BLE001 - AI 层失败回退确定性集
        logger.warning(f"[EnginePlan] 中途换阵 AI 层失败（回退确定性集）: {exc}")
    return {"cull": cull, "source": source}


__all__ = ["fingerprint_routes", "build_engine_plan", "apply_engine_plan"]
