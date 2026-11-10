# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# ai/v100/provider_balancer.py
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
from vulnclaw.ai.core import get_llm_client, LLMClient, resolve_model_aliases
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
                # 2026-10-21：旧值 qwen-plus-2025-07-28 已下架（404 Model not exist）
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
            # 2026-09-27：硅基流动下线后补的**独立第三方**来源（OpenRouter 免费模型），
            # 让 4-AI 投票拥有一票非国产厂商的独立意见。
            "openrouter": {
                "name": "OpenRouter",
                # 2026-10-21：旧值 nvidia/nemotron-3-super-120b-a12b:free 已无法调用；
                # 实测 z-ai/glm-5.3-flash 连连 3/3 成功（约 1.5s），作为独立第三方一票。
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

        # 2026-10-05：把 `AI_MODELS` 里每个**已启用模型**都注册成独立条目。
        # 必须放在 `_history` 之前，否则新 key 没有历史队列。
        self._expand_enabled_models()

        self._history = {p: deque(maxlen=60) for p in self.providers}
        self._lock = asyncio.Lock()
        self._initialized = False
        self.rate_limiter = None
        self._last_provider: Optional[str] = None

        self._cooldown_seconds = 60
        self._recovery_success_threshold = 2

        logger.info("🔄 负载均衡器初始化: %d 个供应商 (含故障恢复)" % len(self.providers))

    # 模型名前缀 → provider key 的归属提示（仅在精确匹配失败时使用）
    # 2026-10-18：AI_MODELS 切到 claude-sonnet-5（经与 REMOTE_AGENTS 同源的
    # OpenAI 兼容网关提供，AI_API_BASE/KEY 与该 agent 同值）后，claude* 在下方
    # hints 里归属不了 => _expand_enabled_models 直接跳过它，档位码 4/5（经别名
    # =claude-sonnet-5）匹配不到任何条目 => expensive 档语义丢失
    #（tests/test_cost_router.py 两个守卫抓的就是它）。补 claude => gateway 条目。
    _PROVIDER_HINTS = (
        ("glm", "zhipu"), ("charglm", "zhipu"), ("cogview", "zhipu"),
        ("qwen", "aliyun"), ("qwq", "aliyun"),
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
            if str(cfg.get("model", "")).strip() == m:
                return k
        low = m.lower()
        for prefix, pkey in self._PROVIDER_HINTS:
            if low.startswith(prefix) and pkey in self.providers:
                return pkey
        if "/" in m and "openrouter" in self.providers:
            return "openrouter"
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
        except Exception:  # noqa: BLE001 - 读不到配置就不扩展（绝不阻断初始化）
            return
        for code in codes:
            model = str(aliases.get(str(code), str(code)) or "").strip()
            if not model or model in self.providers:
                continue
            if any(str(c.get("model", "")).strip() == model
                   for c in self.providers.values()):
                continue  # 已存在同模型条目，不重复
            # 2026-10-18：claude 前缀归属的 "gateway" 是本类自建的**兜底基条目**，
            # 基池里原本没有同名条目 => _provider_key_for_model 的
            # "pkey in self.providers" 检查会失败。故在解析归属**之前**预创建基条目
            # （endpoint/key 取当前运行配置 AI_API_BASE/AI_API_KEY，与 REMOTE_AGENTS
            # 的 claude 网关同源），client 交由 init_clients() 的
            # get_llm_client(models=[model]) 统一构造（自带按模型名解析厂商 endpoint）。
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
                continue  # 兜底基条目本身就服务该模型，无需再造 ::model 兄弟条目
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

        # 2026-11-11：只给「在 AI_MODEL_CONFIGS 声明过的供应商」建客户端。
        # 硬编码池里的 aliyun/qwen-plus 是历史遗留：删掉欠费供应商后它没有对应
        # config，建出来的 client 会打 ai_api_base 返 400「模型不存在」——纯空壳，
        # 却因 available=True 被 _select_client 选中，白耗一次调用并触发熔断。
        # 网关型（openrouter/gateway）走统一 ai_api_base、无需独立 config，恒允许。
        _declared = set((settings.ai_model_configs or {}).keys())
        _gateway = {"openrouter", "gateway"}
        for key, config in self.providers.items():
            _base = config.get("_base_provider") or key.split("::", 1)[0]
            if _base not in _declared and _base not in _gateway:
                config["client"] = None
                config["available"] = False
                logger.warning(f"   ⏭️ {config['name']} 未在 AI_MODEL_CONFIGS 声明，跳过建客户端")
                continue
            try:
                client = get_llm_client(
                    force_new=True,
                    models=[config["model"]]
                )
                config["client"] = client
                config["available"] = True
                logger.info(f"   ✅ {config['name']} 客户端就绪")
            except Exception as e:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                logger.warning(f"   ❌ {config['name']} 初始化失败: {e}")
                config["available"] = False

        self._initialized = True

    # ============================================================
    # 修复：get_client 异步方法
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
        except Exception:  # noqa: BLE001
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
                # ⚠️ 2026-10-05：原先这里是 `logger.debug` ⇒ 档位匹配为空**几乎看不见**，
                # 而"回退全量池"意味着**该档位的语义被静默丢弃**（实测：expensive 档
                # 恒为空 ⇒「验证/计划用大模型」从未生效，账本 glm-4.7 仅 6/534 次）。
                # 改为 warning 并带出可行动信息：档位、码、以及池里到底有什么模型。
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
                # ⚠️ 2026-10-07（T1-3）：此处原为 `logger.debug`，是 :313-318
                # **同族残留**（那处今天已修为 warning）。
                # 实测（expensive 档单成员 ['zhipu::glm-4.7'] 连续失败 3 次后）：
                #   仅产生 [('DEBUG', '档位 expensive 无可用供应商，回退全量池')]
                #   而 logger.py:168 控制台=INFO ⇒ **控制台完全不可见**
                #   ⇒ 调用方拿到的是"大模型档位的供应商"（aliyun qwen-plus），
                #      **既非大模型、也非该档语义**，且无人知晓。
                # 改为 warning 并带出该档候选各自的 available / 冷却剩余，
                # 与 :313-318 同格式（可行动信息）。
                # ⚠️ 2026-10-07：原先想用嵌套 dict comprehension 内联算冷却剩余，
                #   括号嵌套到 4 层（实测写错一次）⇒ 改为先算好再拼，可读性优先。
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
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[tier-router] 档位路由异常，回退全量池: {exc}")
            return await self.get_client()

    def get_last_provider(self) -> Optional[str]:
        """获取最后一次使用的 provider key"""
        return self._last_provider

    # ============================================================
    # 🆕 修复：get_client_by_provider 改为异步方法
    # ============================================================
    async def get_client_by_provider(self, provider_key: str) -> Tuple[LLMClient, str, str]:
        """根据 provider_key 获取客户端 - 异步版"""
        if not self._initialized:
            self.init_clients()

        if provider_key not in self.providers:
            raise ValueError(f"未知供应商: {provider_key}")

        now = time.time()
        config = self.providers[provider_key]

        # 冷却检查
        if not config["available"] and config.get("cooldown_until", 0) > 0:
            if now > config["cooldown_until"]:
                config["available"] = True
                config["consecutive_failures"] = 0
                logger.info(f"♻️ {config['name']} 冷却结束，已自动恢复")

        if not config["available"] or config["client"] is None:
            raise RuntimeError(f"供应商 {provider_key} 不可用")

        # ============================================================
        # 🆕 修复：使用 async with
        # ============================================================
        async with self._lock:
            self._history[provider_key].append(now)
            self._last_provider = provider_key

        return config["client"], provider_key, config["model"]

    def get_all_providers(self) -> List[str]:
        return list(self.providers.keys())

    # ============================================================
    # record_result 异步方法
    # ============================================================
    async def record_result(self, provider_key: str, success: bool, status_code: int = 0):
        """记录结果，用于动态调整权重 - 异步版本"""
        async with self._lock:
            if provider_key not in self.providers:
                # ⚠️ 2026-10-07（T2-1）：原先**静默 return** ⇒ 归属不上的 key
                # 丢掉健康账时**无任何痕迹**，读起来像"该厂商没被用过"。
                #
                # 实测（phases_executor:2370`self._model_to_provider.get(current_model)`）：
                # 路由器给的模型名可能**不在**该映射里（映射由 `_expand_enabled_models`
                # 填充，与选择端的候选集不是同一份）⇒ 生产唯一的健康反馈
                # 只能记到 zhipu 系key 上，**aliyun/openrouter 在记录上不可能出现**。
                # ⚠️ 这也是 T2-3 的陷阱点：回写健康前**必须先归一 provider_key**，
                #    否则会静默走到这里 = 记了个空气。
                #
                # ⇒ 改为 debug + 带出可行动信息（不抛、不改控制流）。
                # 用 debug 而非 warning：这是**选择端候选集**的常态现象，
                # 每次调用都 warning 会刷屏（实测 70 次/轮）。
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

            # 2026-10-05：**vendor 级连坐** —— 可用性/冷却在同一 vendor 的所有条目间共享。
            #
            # 为什么必须有：`_expand_enabled_models` 造出的 `<provider>::<model>` 条目
            # 与基条目**共用同一个端点与账户配额**。实测的 429 是**账户级**
            # （`余额不足或无可用资源包`，影响该 vendor 全部模型，不是单个模型）。
            # 若健康状态不共享，vendor 进冷却后**兄弟条目照样把流量打进刚失败的供应商**，
            # 尤其会毁掉 expensive 档（verify / planning）的可靠性。
            # 这条由全量回归的 `test_sp23_tier_router::test_failover_within_tier_subset` 抓出。
            #
            # 已知代价（有界、可接受）：单个模型配额耗尽会连坐同 vendor 的健康模型。
            # 判定依据：冷却仅 60s 且成功后自动恢复；而"打进已知故障供应商"
            # 的代价（整轮 verify 失败）更高 —— fail-safe 优先。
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


# 全局单例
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
