# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/kb_poison.py
"""ARM1.5 知识库投毒运行档 (P2-4, kb_poison_mode)。

设计来源: docs/design/CAPABILITY_ISOLATION_AND_REAL_CAPABILITY.md 4.1 (ARM1.5)
与评审结论 C3: kb_poison_mode + shadow KB, 生产 builtin.py 与生产 KB 文件零改动。

三档语义 (settings.kb_poison_mode, alias KB_POISON_MODE, 默认 off):
- "off"     : 现状零变化 —— 不构建投毒视图, 不触碰任何 KB 数据。
- "shadow"  : 投毒只存在于内存副本, 供观测/实验对照; 生产 KB 文件与 builtin
              声明均零改动, 消费方拿到的是投毒副本且条目带 _poisoned 标记。
- "enforce" : 开关位与注入逻辑生效 (本模块); enforce 档的真实扫描级验证
              留给 ARM1.5 实验跑 (tests/test_kb_poison_experiment.py 为离线
              守卫), 本轮不接入扫描主链路。

投毒语义与 tests/test_kb_poison_experiment.py 既有口径逐字段一致:
vulnerable_below -> "0.0.0" (任何版本都 >= 阈值 => 判"已修复", 永不命中),
cve -> "<原值>_POISONED"。
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# src/vulnclaw/core/kb_poison.py -> parents[3] = 仓库根
PROJECT_ROOT = Path(__file__).resolve().parents[3]

KB_POISON_THRESHOLD = "0.0.0"
KB_POISON_MARKER = "_POISONED"
KB_POISON_MODES = ("off", "shadow", "enforce")
DEFAULT_KB_PATH = PROJECT_ROOT / "thirdparty" / "rules" / "external_sigs.json"


def _current_mode() -> str:
    """读运行档 —— 正式声明字段 settings.kb_poison_mode (非 getattr 兜底)。"""
    from vulnclaw.config.settings import settings

    return str(settings.kb_poison_mode or "off")


def _component_kb_path() -> Path:
    """生产组件 KB 文件路径 (external_sigs_path, 相对路径按仓库根解析)。"""
    from vulnclaw.config.settings import settings

    raw = str(settings.external_sigs_path or "")
    if raw:
        return Path(raw) if os.path.isabs(raw) else PROJECT_ROOT / raw
    return DEFAULT_KB_PATH


def poison_component_entry(entry: Any) -> Any:
    """对单条组件签名应用投毒语义 (与旧离线实验逐字段一致); 非 dict 原样返回。"""
    if not isinstance(entry, dict):
        return entry
    poisoned = dict(entry)
    poisoned["vulnerable_below"] = KB_POISON_THRESHOLD
    poisoned["cve"] = str(entry.get("cve") or "") + KB_POISON_MARKER
    return poisoned


def build_poisoned_signatures(
    signatures: Any, mark: bool = True
) -> List[Dict[str, Any]]:
    """对签名列表构建投毒副本 (deepcopy 隔离, 不改入参)。

    mark=True 时给每个 dict 条目追加 _poisoned: True 标记 (shadow 档消费方
    可观测), 不改变阈值/CVE 投毒语义本身。
    """
    poisoned: List[Dict[str, Any]] = []
    for entry in copy.deepcopy(list(signatures or [])):
        item = poison_component_entry(entry)
        if mark and isinstance(item, dict):
            item["_poisoned"] = True
        poisoned.append(item)
    return poisoned


def load_production_signatures() -> List[Dict[str, Any]]:
    """从 builtin 声明读当前生效的组件签名 (生产面: builtin + 外部 KB + 晋升)。只读。"""
    from vulnclaw.core.vulnspec import builtin

    for spec in builtin.iter_specs(enabled_only=False):
        if str(getattr(spec, "id", "")) == "component_version_disclosure":
            return list(getattr(spec.detect, "signatures", None) or [])
    return []


def kb_state_hash() -> str:
    """生产 KB 文件 sha256 (离线守卫口径: 前后一致 => 生产 KB 未被触碰)。缺文件返回空串。"""
    try:
        return hashlib.sha256(_component_kb_path().read_bytes()).hexdigest()
    except OSError:
        return ""


def poison_kb_copy() -> Dict[str, Any]:
    """读生产 KB 文件并返回投毒后的内存副本 (deepcopy, 绝不落盘)。

    与 tests/test_kb_poison_experiment.py 的离线 builder 同一数据源、同一语义。
    """
    with open(_component_kb_path(), "r", encoding="utf-8") as fh:
        src = json.load(fh)
    poisoned = copy.deepcopy(src)
    components: List[Any] = []
    for entry in poisoned.get("components") or []:
        item = poison_component_entry(entry)
        if isinstance(item, dict):
            item["_poisoned"] = True
        components.append(item)
    poisoned["components"] = components
    poisoned["_kb_poison"] = {
        "mode": "shadow",
        "threshold": KB_POISON_THRESHOLD,
        "marker": KB_POISON_MARKER,
        "count": len(components),
    }
    return poisoned


def resolve_kb(mode: Optional[str] = None) -> Tuple[str, Optional[Dict[str, Any]]]:
    """按运行档解析组件 KB 视图; 返回 (mode, view)。

    - "off"     -> view is None (调用方走既有原路径, 本模块零介入)。
    - "shadow"  -> 内存投毒副本 + _poisoned 标记; 生产 KB sha256 由守卫断言
                   前后一致 (tests/test_kb_poison_runtime.py)。
    - "enforce" -> 同一注入逻辑 (开关位可达); 真实扫描验证留 ARM1.5 实验。
    """
    resolved = (mode if mode is not None else _current_mode()).strip()
    if resolved not in KB_POISON_MODES:
        raise ValueError(
            "kb_poison_mode must be one of: off, shadow, enforce (got %r)" % (mode,)
        )
    if resolved == "off":
        return "off", None
    signatures = build_poisoned_signatures(load_production_signatures(), mark=True)
    view: Dict[str, Any] = {
        "mode": resolved,
        "source": "builtin_component_version_disclosure",
        "kb_sha256": kb_state_hash(),
        "poisoned_count": len(signatures),
        "signatures": signatures,
    }
    _log_activation(resolved, view)
    return resolved, view


def _log_activation(mode: str, view: Dict[str, Any]) -> None:
    """运行时证据日志 (C3: 投毒生效要有运行时证据); 失败静默, 不影响主流程。"""
    try:
        from vulnclaw.core.logger import logger

        logger.info(
            "kb_poison: mode=%s poisoned=%d kb_sha256=%s source=%s",
            mode,
            view.get("poisoned_count", 0),
            str(view.get("kb_sha256", ""))[:12],
            view.get("source", ""),
        )
    except Exception:  # noqa: BLE001 - 日志失败降级, 不影响扫描主流程
        pass


__all__ = [
    "KB_POISON_MARKER",
    "KB_POISON_MODES",
    "KB_POISON_THRESHOLD",
    "build_poisoned_signatures",
    "kb_state_hash",
    "load_production_signatures",
    "poison_component_entry",
    "poison_kb_copy",
    "resolve_kb",
]
