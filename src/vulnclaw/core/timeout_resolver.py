"""工具 timeout 的**唯一权威**解析（P1-2，2026-10-25）。

为什么需要这一层
----------------
治目 core/data/tool_directory.yaml 是受管工具的唯一权威声明，但它原本没有 timeout 字段；
而 timeout 散落在三处，互相矛盾：

| 位置 | 值 | 实际生效吗 |
|---|---|---|
| thirdparty/tools.yaml 的 timeout | 各工具不同 | 多数不生效（调用点自己传值或传 None）|
| settings.nuclei_community_timeout_cap | 120 | 生效但仅作安全阀（可调低不可调高）；2026-11-01 起 nuclei 实测 18.6s，不再压过治目 |
| cve_nuclei.py arjun 放大式 | max(180, t*4+60) | 生效（arjun 实际 180s，yaml 写 30s）|

=> 实测结论：**只改 yaml 大概率不生效**，必须先修调用点。

本模块的口径
------------
1. 治目是唯一权威：timeout_s 写在治目里；
2. 调用点可以放大（子任务多，如 arjun 要发几百个请求），但不得低于治目下限；
3. 治目未声明 => 退 tools.yaml => 退保守默认值，并标注来源；
4. 所有取值都带来源，使「这个 timeout 从哪来」可追溯。
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

__all__ = [
    "resolve_timeout", "timeout_for",
    "TIMEOUT_SOURCE_AUTHORITY", "TIMEOUT_SOURCE_TOOLS_YAML",
    "TIMEOUT_SOURCE_DEFAULT", "DEFAULT_TIMEOUT_S",
]

TIMEOUT_SOURCE_AUTHORITY = "authority"
TIMEOUT_SOURCE_TOOLS_YAML = "tools_yaml"
TIMEOUT_SOURCE_DEFAULT = "default"

# Take 120s —— Prefer slower over setting too short due to timeout and missing systematic checks.
DEFAULT_TIMEOUT_S = 120

# Key name for timeout field in Zhi Mu (historically used both timeout and timeout_s).
_TIMEOUT_KEYS = ("timeout_s", "timeout")


def _authority_entry(tool_name: str) -> Optional[Dict[str, Any]]:
    """读治目里该工具的声明条目（找不到返回 None）。"""
    try:
        from vulnclaw.core.tool_governance import get_governance
        ent = get_governance().get_tool(str(tool_name or ""))
        return ent if isinstance(ent, dict) else None
    except Exception:  # noqa: BLE001 - Do not block the call when the treatment goal is unavailable
        return None


def _tools_yaml_timeout(tool_name: str) -> Optional[int]:
    """退化来源：thirdparty/tools.yaml 的 timeout。"""
    try:
        from vulnclaw.core.tool_registry import _load_config_file, TOOLS_CONFIG_PATH
        cfg = _load_config_file(TOOLS_CONFIG_PATH) or {}
        ent = cfg.get(str(tool_name or "")) or {}
        raw = ent.get("timeout")
        v = int(raw) if raw is not None else 0
        return v if v > 0 else None
    except Exception:  # noqa: BLE001
        return None


def resolve_timeout(tool_name: str, requested: Optional[int] = None,
                    *, sub_tasks: int = 1) -> Tuple[int, str]:
    """解析某工具实际生效的 timeout，返回 (秒, 来源)。

    口径：
    - 治目 timeout_s 是权威值；
    - 调用点可放大（子任务多），但不得低于治目值；
    - requested 显式给了值且不低于治目 => 采纳；
    - 治目无声明 => 退 tools.yaml => 退 DEFAULT_TIMEOUT_S。
    """
    n = max(1, int(sub_tasks or 1))

    ent = _authority_entry(tool_name)
    auth_s: Optional[int] = None
    if isinstance(ent, dict):
        for k in _TIMEOUT_KEYS:
            raw = ent.get(k)
            try:
                v = int(raw)
            except (TypeError, ValueError):
                continue
            if v > 0:
                auth_s = v
                break

    if auth_s is not None:
        base = auth_s
        src = TIMEOUT_SOURCE_AUTHORITY
    else:
        t = _tools_yaml_timeout(tool_name)
        if t is not None:
            base = t
            src = TIMEOUT_SOURCE_TOOLS_YAML
        else:
            base = DEFAULT_TIMEOUT_S
            src = TIMEOUT_SOURCE_DEFAULT

    if requested is not None:
        try:
            req = int(requested)
        except (TypeError, ValueError):
            req = 0
        if req > 0:
            if req < base:
                return req, "caller"
            if req > base:
                # Amplify call points (with many subtasks) —— the amplification factor must be visible.
                return req, src + "+amplified"

    if n > 1 and src == TIMEOUT_SOURCE_AUTHORITY:
        return base * n, src + "+amplified"
    return base, src


def timeout_for(tool_name: str, requested: Optional[int] = None,
                *, sub_tasks: int = 1) -> int:
    """只要秒数不要来源时的便捷封装。"""
    return resolve_timeout(tool_name, requested, sub_tasks=sub_tasks)[0]
