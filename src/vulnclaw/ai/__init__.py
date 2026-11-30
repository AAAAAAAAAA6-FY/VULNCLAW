# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""AI 能力包公共导出面（门面）。

名实对照：具体能力实现集中在 ai/core.py（LLM 预算/模型路由/规则引擎/记忆等合集）；
ReAct 智能体在 ai/dispatcher.py；默认扫描编排主链在 ai/orchestration/。
本文件只做公共符号再导出，不含业务逻辑。
"""

from .core import (
    AdaptiveML, get_adaptive_ml,
    LocalLLM, get_local_llm,
    ModelRouter, get_model_router, TASK_MODEL_MAPPING,
    AgentRuleEngine, get_rule_engine,
    VectorMemory, get_memory,
    ClueEngine, process_url_for_clues, get_clue_engine,
    ScanBrief, ContextManager,
)

__all__ = [
    "AdaptiveML", "get_adaptive_ml",
    "LocalLLM", "get_local_llm",
    "ModelRouter", "get_model_router", "TASK_MODEL_MAPPING",
    "AgentRuleEngine", "get_rule_engine",
    "VectorMemory", "get_memory",
    "ClueEngine", "process_url_for_clues", "get_clue_engine",
    "ScanBrief", "ContextManager",
]
