# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# ai/orchestration/provider_balancer.py
"""
三供应商负载均衡器 - 修复版 v2.0
修复：
1. #17: 增加 get_last_provider 方法
2. #11: 故障恢复机制 - 失败3次后进入冷却期，冷却后自动恢复
3. 🆕 修复异步锁错误：record_result 改为 async 方法，使用 async with
4. 🆕 修复 get_client 改为 async 方法，使用 async with
5. 🆕 修复 get_client_by_provider 改为 async 方法，使用 async with
6. 🆕 修复所有调用 get_client_by_provider 的地方加 await
"""

import asyncio
import time
from collections import deque

from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.ai.core import get_llm_client, get_configured_ai_models, LLMClient, resolve_model_aliases
from typing import Dict, List, Optional, Tuple


class ProviderBalancer:
    """
    三供应商负载均衡器
    - 轮询 + 加权分配
    - 自动故障转移
    - QPS自适应
    - 每个供应商独立限流
    - 故障冷却后自动恢复
    """

    def __init__(self):
        self.providers = {
            "zhipu": {
                "name": "智谱",
                "model": "glm-4-flash",
                "weight": 10,
                "qps_limit": 5,
                "available": True,
                "fail_count": 0,
                "success_count": 0,
                "last_fail": 0,
                "client": None,
                "current_qps": 0,
                "cooldown_until": 0,
                "consecutive_failures": 0,
            },
            "aliyun": {
                "name": "阿里云",
                "model": "qwen-plus",
                "weight": 8,
                "qps_limit": 5,
                "available": True,
                "fail_count": 0,
                "success_count": 0,
                "last_fail": 0,
                "client": None,
                "current_qps": 0,
                "cooldown_until": 0,
                "consecutive_failures": 0,
            },
            "openrouter": {
                "name": "OpenRouter",
                "model": "z-ai/glm-5.3-flash",
                "weight": 6,
                "qps_limit": 2,
                "available": True,
                "fail_count": 0,
                "success_count": 0,
                "last_fail": 0,
                "client": None,
                "current_qps": 0,
                "cooldown_until": 0,
                "consecutive_failures": 0,
            }
        }

        # Must be placed before `_history`, otherwise new keys have no history queue.
        self._expand_enabled_models()

        self._history = {p: deque(maxlen=60) for p in self.providers}
        self._lock = asyncio.Lock()
        self._initialized = False
        self.rate_limiter = None
        self._last_provider: Optional[str] = None

        self._cooldown_seconds = 60
        self._recovery_success_threshold = 2

        logger.info("🔄 负载均衡器初始化: %d 个供应商 (含故障恢复)" % len(self.providers))

    # Model name prefix → hints at the ownership of provider key (used only when exact match fails)
    # (tests/test_cost_router.py the two guards are for it). Add claude => gateway entry.
    _PROVIDER_HINTS = (
        ("glm", "zhipu"), ("charglm", "zhipu"), ("cogview", "zhipu"),
        ("qwen", "aliyun"), ("qwq", "aliyun"),
        ("deepseek", "siliconflow"),  # R141: deepseek 官方 key 落在 AI_MODEL_CONFIGS["siliconflow"]，deepseek* 模型必须能归组
        ("buddy", "buddy"),  # R145: 本地 workbuddy 代理(AI_MODEL_CONFIGS["buddy"])，buddy:* 模型归组
        ("claude", "gateway"),
    )

    def _provider_key_for_model(self, model: str) -> Optional[str]:
        """判定能服务该模型的 provider key（只返回**已存在**的 key）。

        顺序：① 已有条目的 `model` 精确匹配；② 前缀提示（glm*→zhipu / qwen*→aliyun）；
        ③ 含 `/` 的第三方命名（`vendor/model[:tag]`）→ openrouter。
        判定不出来返回 None（**不猜**）。
        """
        m = str(model or "").strip()
        if not m:
            return None
        for k, cfg in self.providers.items():
            # R141: 排除 <provider>::<model> 兄弟条目 —— 精确匹配只能落在基条目上,
            # 否则兄弟条目抢先命中, 返回的 key 归属到兄弟而非 provider 本体。
            if "::" in k:
                continue
            if str(cfg.get("model", "")).strip() == m:
                return k
        low = m.lower()
        for prefix, pkey in self._PROVIDER_HINTS:
            if low.startswith(prefix) and pkey in self.providers:
                return pkey
        if "/" in m and "openrouter" in self.providers:
            return "openrouter"
        # R141: hint 前缀未命中时, 按 AI_MODEL_CONFIGS 声明的 models 反查归属(与
        # core.py _declared_provider_for 同口径)——否则换 provider 后新模型名
        # 解析不出归属, _expand_enabled_models 直接 continue, 档位路由全灭。
        try:
            cfgs = settings.ai_model_configs or {}
            want = low
            for provider_key, cfg in cfgs.items():
                if not isinstance(cfg, dict):
                    continue
                declared = cfg.get("models") or cfg.get("model_ids") or []
                if isinstance(declared, str):
                    _s = declared.strip()
                    if _s.startswith("["):
                        import json as _json
                        try:
                            declared = _json.loads(_s)
                        except Exception:  # noqa: BLE001 - JSON 声明解析失败回退手工切分（容忍脏配置）
                            declared = [x.strip().strip('"').strip("'")
                                        for x in _s.strip("[]").split(",") if x.strip()]
                    else:
                        declared = [declared]
                if isinstance(declared, (list, tuple)):
                    for item in declared:
                        if str(item or "").strip().lower() == want:
                            return provider_key
        except Exception:  # noqa: BLE001 - 归属判定容错, 失败按原样返回 None
            pass
        return None

    def _expand_enabled_models(self) -> None:
        """为 `AI_MODELS` 里每个已启用模型建立独立 provider 条目。

        ⚠️ 为什么必须有（2026-10-05 实测）：本类原先的数据模型是
        **「一个 provider 只能有一个 model」**，硬编码为
        `glm-4-flash` / `qwen-plus-2025-07-28` / `nvidia/...:free`。
        而档位码经 `AI_MODEL_ALIASES` 解析出的是
        `glm-4-flash` / `qwen3.7-flash` / **`glm-4.7`** ⇒

            `_providers_for_codes(['4','5'])`  ->  **[]**（实测）
            `get_client_for_tier('expensive')` -> 走"无匹配供应商 → **回退全量池**"

        而全量池里**根本没有 glm-4.7** ⇒ 「验证/计划用大模型」这一声明
        **从未生效过**（铁律 15 声明≠接线）。账本佐证：`glm-4.7` 仅 6/534 次调用。

        扩展方式为**增量**：原 3 个 key 原样保留（向后兼容），新增
        `"<provider>::<model>"` 条目并各自持有独立 client。
        """
        try:
            from vulnclaw.config.settings import settings as _st

            codes = list(_st.ai_models or [])
            aliases = dict(_st.ai_model_aliases or {})
        except Exception:  # noqa: BLE001 - Do not expand if configuration is unreadable (never block initialization)
            return
        for code in codes:
            model = str(aliases.get(str(code), str(code)) or "").strip()
            if not model or model in self.providers:
                continue
            if any(str(c.get("model", "")).strip() == model
                   for c in self.providers.values()):
                continue
            # 'pkey in self.providers' check will fail. Therefore, pre-create base entry before parsing ownership
            _low = str(model).strip().lower()
            for _prefix, _hint_key in self._PROVIDER_HINTS:
                if _low.startswith(_prefix) and _hint_key not in self.providers:
                    self.providers[_hint_key] = {
                        "name": _hint_key,
                        "model": model,
                        "weight": 6,
                        "qps_limit": 2,
                        "available": True,
                        "fail_count": 0,
                        "success_count": 0,
                        "last_fail": 0,
                        "client": None,
                        "current_qps": 0,
                        "cooldown_until": 0,
                        "consecutive_failures": 0,
                        "endpoint": str(_st.ai_api_base or ""),
                        "api_key": str(_st.ai_api_key or ""),
                    }
                    break
            pkey = self._provider_key_for_model(model)
            if pkey and str(self.providers[pkey].get("model", "")).strip() == model:
                continue
            if not pkey:
                logger.warning(
                    "⚠️ 已启用模型 %s 找不到归属 provider ⇒ 档位路由会忽略它"
                    "（配置缺失，不是静默跳过）", model)
                continue
            if pkey not in self.providers:
                base_entry = {
                    "name": pkey,
                    "model": model,
                    "weight": 6,
                    "qps_limit": 2,
                    "available": True,
                    "fail_count": 0,
                    "success_count": 0,
                    "last_fail": 0,
                    "client": None,
                    "current_qps": 0,
                    "cooldown_until": 0,
                    "consecutive_failures": 0,
                    "endpoint": str(_st.ai_api_base or ""),
                    "api_key": str(_st.ai_api_key or ""),
                }
                self.providers[pkey] = base_entry
                pkey_src = base_entry
            else:
                pkey_src = self.providers[pkey]
            entry = dict(pkey_src)
            entry.update({
                "name": f"{pkey_src.get('name', pkey)}:{model}",
                "model": model,
                "client": None,
                "available": True,
                "fail_count": 0,
                "success_count": 0,
                "last_fail": 0,
                "current_qps": 0,
                "cooldown_until": 0,
                "consecutive_failures": 0,
                "_base_provider": pkey,
            })
            self.providers[f"{pkey}::{model}"] = entry

    def init_clients(self, rate_limiter=None):
        if self._initialized:
            return

        self.rate_limiter = rate_limiter

        # The hardcoded pool's aliyun/qwen-plus is a legacy issue: it has no corresponding after deleting unpaid suppliers
        _declared = set((settings.ai_model_configs or {}).keys())
        _gateway = {"openrouter", "gateway"}
        # 2026-11-16: a provider can be declared in AI_MODEL_CONFIGS yet still name
        # a model the single ai_api_base cannot serve. Keep such entries visible in
        # get_stats() but never build a client for them (the legacy aliyun/qwen-plus
        # entry revives exactly this way once an aliyun config is added). A gateway
        # name is not an exemption: _r2_main.log logged 45x HTTP 400 code 1211 for
        # openrouter/z-ai/glm-5.3-flash because AI_MODEL_CONFIGS declares no
        # openrouter section, so the deployed pool is the single source of truth.
        _deployed = set(get_configured_ai_models())
        for key, config in self.providers.items():
            _base = config.get("_base_provider") or key.split("::", 1)[0]
            if (_base not in _declared and _base not in _gateway) or (
                _deployed
                and str(config["model"]).strip() not in _deployed
            ):
                config["client"] = None
                config["available"] = False
                logger.warning(f"   ⏭️ {config['name']} 未在 AI_MODEL_CONFIGS 声明或模型不在部署池，跳过建客户端")
                continue
            try:
                client = get_llm_client(
                    force_new=True,
                    models=[config["model"]]
                )
                config["client"] = client
                config["available"] = True
                logger.info(f"   ✅ {config['name']} 客户端就绪")
            except Exception as e:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exceptions must not interrupt the main process
                logger.warning(f"   ❌ {config['name']} 初始化失败: {e}")
                config["available"] = False

        self._initialized = True

    # ============================================================
    # ============================================================
    async def get_client(self) -> Tuple[LLMClient, str, str]:
        """获取最优供应商的客户端（负载均衡）- 异步版"""
        return await self._select_client(list(self.providers.keys()))

    async def _select_client(self, provider_keys: list[str]) -> tuple[LLMClient, str, str]:
        """在给定 provider 子集内执行既有负载均衡+故障冷却选择逻辑。

        get_client() 与 get_client_for_tier() 共用；传入全量 keys 时行为与旧版完全一致。
        """
        if not self._initialized:
            self.init_clients()

        now = time.time()
        for key in provider_keys:
            config = self.providers.get(key)
            if config is None:
                continue
            if (not config["available"] and config.get("cooldown_until", 0) > 0
                    and now > config["cooldown_until"]):
                config["available"] = True
                config["consecutive_failures"] = 0
                logger.info(f"♻️ {config['name']} 冷却结束，已自动恢复")

        available = []
        for key in provider_keys:
            config = self.providers.get(key)
            if config is None:
                continue
            if config["available"] and config["client"] is not None:
                available.append((key, config))

        if not available:
            for key in provider_keys:
                config = self.providers.get(key)
                if config is None:
                    continue
                if config["client"] is not None:
                    config["available"] = True
                    config["consecutive_failures"] = 0
                    available.append((key, config))
            logger.warning("⚠️ 所有供应商不可用，强制恢复")

        if not available:
            raise RuntimeError("所有供应商均不可用")

        async with self._lock:
            for key, config in available:
                recent = [t for t in self._history.get(key, []) if t > now - 1]
                config["current_qps"] = len(recent)

            best_key, best_config = min(
                available,
                key=lambda item: item[1]["current_qps"] / max(0.1, item[1]["weight"])
            )

            self._history[best_key].append(now)
            self._last_provider = best_key

        return best_config["client"], best_key, best_config["model"]

    def _tier_codes(self, tier: str) -> list[str]:
        """读取档位对应模型码列表（settings 带默认；支持逗号分隔字符串）。"""
        if tier == "cheap":
            key = "tier_cheap_codes"
            default = ["1", "2"]
        else:
            key = "tier_expensive_codes"
            default = ["4", "5"]
        raw = getattr(settings, key, None)
        if raw is None:
            return list(default)
        if isinstance(raw, str):
            return [m.strip() for m in raw.split(",") if m.strip()]
        if isinstance(raw, (list, tuple)):
            return [str(m).strip() for m in raw if str(m).strip()]
        return list(default)

    def _providers_for_codes(self, codes: list[str]) -> list[str]:
        """按模型码（经别名解析为模型名）过滤 provider 子集；无匹配返回空列表。"""
        if not codes:
            return []
        try:
            models = resolve_model_aliases(codes)
        except Exception:  # noqa: BLE001 - 别名解析失败按原样透传（codes 已是合法模型名列表）
            models = [str(c) for c in codes]
        wanted = {str(m).strip() for m in models if str(m).strip()}
        return [k for k, cfg in self.providers.items() if str(cfg.get("model", "")).strip() in wanted]

    async def get_client_for_tier(self, tier: str) -> tuple[LLMClient, str, str]:
        """分层路由：cheap=便宜快（粗筛/分类档），expensive=贵（验证/计划档）。

        开关（settings.model_tier_routing）关闭时完全回退原 get_client()，行为与旧版一致；
        档位内仍走既有故障/冷却路由（在对应模型码子集内选择）。
        任何异常或子集为空/无可用成员 → 回退全量池，绝不影响扫描主流程。
        """
        try:
            if tier not in ("cheap", "expensive"):
                return await self.get_client()
            if not settings.model_tier_routing:
                return await self.get_client()
            keys = self._providers_for_codes(self._tier_codes(tier))
            if not keys:
                logger.warning(
                    "⚠️ [tier-router] 档位 %s 的模型码 %r **匹配不到任何 provider**，"
                    "已回退全量池（该档位语义丢失）。池中模型: %r",
                    tier, self._tier_codes(tier),
                    [str(c.get("model", "")) for c in self.providers.values()],
                )
                return await self.get_client()
            now = time.time()
            usable = []
            for key in keys:
                cfg = self.providers.get(key)
                if cfg is None or cfg["client"] is None:
                    continue
                if cfg["available"]:
                    usable.append(key)
                    continue
                cooldown = cfg.get("cooldown_until", 0)
                if cooldown > 0 and now > cooldown:
                    usable.append(key)
            if not usable:
                # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
                _cand_state = {}
                for _k in keys:
                    _cfg = self.providers.get(_k) or {}
                    _cd = float(_cfg.get("cooldown_until", 0) or 0)
                    _cand_state[_k] = {
                        "available": bool(_cfg.get("available")),
                        "cooldown_remaining": max(0.0, round(_cd - now, 1)),
                    }
                logger.warning(
                    "⚠️ [tier-router] 档位 %s 的供应商**全部不可用**（冷却中或未就绪），"
                    "已回退全量池（该档位语义丢失）。候选: %r",
                    tier, _cand_state,
                )
                return await self.get_client()
            return await self._select_client(keys)
        except Exception as exc:  # noqa: BLE001 - 档位路由异常回退全量池选路，服务可用性优先于路由精度
            logger.debug(f"[tier-router] 档位路由异常，回退全量池: {exc}")
            return await self.get_client()

    def get_last_provider(self) -> Optional[str]:
        """获取最后一次使用的 provider key"""
        return self._last_provider

    # ============================================================
    # ============================================================
    async def get_client_by_provider(self, provider_key: str) -> Tuple[LLMClient, str, str]:
        """根据 provider_key 获取客户端 - 异步版"""
        if not self._initialized:
            self.init_clients()

        if provider_key not in self.providers:
            raise ValueError(f"未知供应商: {provider_key}")

        now = time.time()
        config = self.providers[provider_key]

        if not config["available"] and config.get("cooldown_until", 0) > 0:
            if now > config["cooldown_until"]:
                config["available"] = True
                config["consecutive_failures"] = 0
                logger.info(f"♻️ {config['name']} 冷却结束，已自动恢复")

        if not config["available"] or config["client"] is None:
            raise RuntimeError(f"供应商 {provider_key} 不可用")

        # ============================================================
        # ============================================================
        async with self._lock:
            self._history[provider_key].append(now)
            self._last_provider = provider_key

        return config["client"], provider_key, config["model"]

    def get_all_providers(self) -> List[str]:
        return list(self.providers.keys())

    # ============================================================
    # ============================================================
    async def record_result(self, provider_key: str, success: bool, status_code: int = 0):
        """记录结果，用于动态调整权重 - 异步版本"""
        async with self._lock:
            if provider_key not in self.providers:
                #
                # Can only be recorded on zhipu system key, **aliyun/openrouter cannot appear in the record**.
                # ⚠️ This is also a trap point for T2-3: **provider_key must be normalized before writing health**,
                # Otherwise, it will silently reach here = recorded nothing.
                #
                logger.debug(
                    f"[balancer] 健康反馈丢弃：provider_key={provider_key!r} "
                    f"不在已登记供应商内（可能该模型无厂商归属）"
                    f" ⇒ 本次结果**未记入任何厂商账**。"
                    f"已登记: {sorted(self.providers)}"
                )
                return

            config = self.providers[provider_key]
            now = time.time()

            if success:
                config["success_count"] += 1
                config["fail_count"] = max(0, config["fail_count"] - 1)
                config["weight"] = min(10, config["weight"] + 0.3)

                config["consecutive_failures"] = 0
                if not config["available"] and config.get("cooldown_until", 0) > 0:
                    if now > config["cooldown_until"]:
                        config["available"] = True
                        logger.info(f"♻️ {config['name']} 冷却结束，已自动恢复")
            else:
                config["fail_count"] += 1
                config["consecutive_failures"] += 1
                config["weight"] = max(1, config["weight"] - 0.5)
                config["last_fail"] = now

                if config["consecutive_failures"] >= 3:
                    config["available"] = False
                    config["cooldown_until"] = now + self._cooldown_seconds
                    logger.warning(
                        f"⚠️ {config['name']} 连续失败 {config['consecutive_failures']} 次，"
                        f"进入冷却 {self._cooldown_seconds}s，将在 {time.strftime('%H:%M:%S', time.localtime(config['cooldown_until']))} 恢复"
                    )

                if status_code == 429:
                    config["weight"] = max(1, config["weight"] - 2)
                    logger.warning(f"⏳ {config['name']} 触发限流，降低权重")

            if config["available"] and config["weight"] < 5:
                config["weight"] = min(10, config["weight"] + 0.05)

            #
            # Why `_expand_enabled_models` must create `<provider>::<model>` entries,
            # If the health status is not shared, after the vendor cools down, the **sibling entries still send traffic to the just failed vendor**,
            # This was caught by the `test_sp23_tier_router::test_failover_within_tier_subset` from full regression.
            #
            # The cost (whole round verify failure) is higher —— fail-safe takes priority.
            _base = config.get("_base_provider") or provider_key
            for _k, _cfg in self.providers.items():
                if _k == provider_key:
                    continue
                if _k != _base and _cfg.get("_base_provider") != _base:
                    continue
                _cfg["available"] = config["available"]
                _cfg["consecutive_failures"] = config["consecutive_failures"]
                if not config["available"]:
                    _cfg["cooldown_until"] = config["cooldown_until"]

    def get_stats(self) -> Dict:
        """获取统计信息"""
        stats = {}
        now = time.time()
        for key, config in self.providers.items():
            stats[key] = {
                "name": config["name"],
                "model": config["model"],
                "available": config["available"],
                "weight": config["weight"],
                "success": config["success_count"],
                "fail": config["fail_count"],
                "current_qps": config.get("current_qps", 0),
                "qps_limit": config.get("qps_limit", 5),
                "consecutive_failures": config.get("consecutive_failures", 0),
                "cooldown_remaining": max(0, config.get("cooldown_until", 0) - now) if not config["available"] else 0,
            }
        return stats


_balancer = None


def get_balancer() -> ProviderBalancer:
    global _balancer
    if _balancer is None:
        _balancer = ProviderBalancer()
    return _balancer


async def get_tier_client(tier: str = "cheap") -> tuple[LLMClient, str, str]:
    """模块级辅助：取指定档位客户端（开关关闭/异常自动回退全量池）。"""
    return await get_balancer().get_client_for_tier(tier)


__all__ = ['ProviderBalancer', 'get_balancer', 'get_tier_client']
