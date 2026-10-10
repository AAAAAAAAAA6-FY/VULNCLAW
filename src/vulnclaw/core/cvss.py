"""CVSS v3.1 基础分（Base Score）计算。

规范：https://www.first.org/cvss/v3.1/specification-document

范围：**只处理基础度量组**（Base）AV/AC/PR/UI/S/C/I/A。
时间（Temporal）与环境（Environmental）度量组不在本模块范围内。

设计约定：
- 纯计算模块，只依赖标准库（math / typing），**不 import 项目内任何模块**，避免循环依赖；
- 任何无法解析的输入一律返回 ``(0.0, "None")`` 且**不抛异常**——
  报告链路上的一行脏数据不应该让整份报告崩掉。

用法::

    >>> from vulnclaw.core.cvss import cvss_v31_base
    >>> cvss_v31_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    (9.8, 'Critical')
"""

from __future__ import annotations

import math
from typing import Dict, Optional, Tuple

__all__ = ["cvss_v31_base", "roundup", "severity_from_score", "INVALID"]

# 无法解析 / 无影响时的统一返回值（报告链对它的期望：不抛异常、字段可用）
INVALID: Tuple[float, str] = (0.0, "None")

# ---- 度量权重（规范 7.1 Base Metrics）----
_AV_WEIGHT: Dict[str, float] = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC_WEIGHT: Dict[str, float] = {"L": 0.77, "H": 0.44}
_UI_WEIGHT: Dict[str, float] = {"N": 0.85, "R": 0.62}
_CIA_WEIGHT: Dict[str, float] = {"H": 0.56, "L": 0.22, "N": 0.0}
# PR 的权重随 Scope 变化：S=U 与 S=C 是**两张不同的表**（最常见的实现错误点之一）
_PR_WEIGHT_UNCHANGED: Dict[str, float] = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_WEIGHT_CHANGED: Dict[str, float] = {"N": 0.85, "L": 0.68, "H": 0.50}

# 合法取值表：既用于取值合法性校验，也用于拒绝任何不属于 Base 组的度量
_METRIC_VALUES: Dict[str, Tuple[str, ...]] = {
    "AV": ("N", "A", "L", "P"),
    "AC": ("L", "H"),
    "PR": ("N", "L", "H"),
    "UI": ("N", "R"),
    "S": ("U", "C"),
    "C": ("H", "L", "N"),
    "I": ("H", "L", "N"),
    "A": ("H", "L", "N"),
}
_REQUIRED_METRICS = frozenset(_METRIC_VALUES)
# 向量串前缀（CVSS:3.1/... / CVSS:3.0/...），解析时可选
_PREFIX = "CVSS:"


def roundup(x: float) -> float:
    """CVSS v3.1 的 Roundup 函数（**与 v3.0 的 ceil 语义不同**）。

    v3.1 的做法是：先按 1e-5 精度取整，若结果恰好落在 0.1 的整数倍上则直接采用
    （吸收浮点误差，避免 9.799999999 被抬成 9.8 以外的值），否则向 0.1 进位。
    """
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def severity_from_score(score: float) -> str:
    """基础分 -> v3.1 定性严重级别（None / Low / Medium / High / Critical）。"""
    if score <= 0.0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def _parse_base_vector(vector: str) -> Optional[Dict[str, str]]:
    """把向量串解析成 Base 度量字典；任何不合规的输入返回 None（绝不抛异常）。"""
    if not isinstance(vector, str):
        return None
    text = vector.strip()
    if not text:
        return None

    parts = text.split("/")
    # 可选前缀（含 CVSS:3.1 / CVSS:3.0 等）；出现前缀就丢掉它
    if parts and parts[0].strip().upper().startswith(_PREFIX):
        parts = parts[1:]
    if not parts:
        return None

    metrics: Dict[str, str] = {}
    for raw_part in parts:
        part = raw_part.strip()
        if not part or ":" not in part:
            return None
        key, _, value = part.partition(":")
        key = key.strip().upper()
        value = value.strip().upper()
        if value not in _METRIC_VALUES.get(key, ()):
            # 既拦非法取值（AV:X），也拦不属于 Base 组的多余度量（E:P / MAV:N ...）
            return None
        if key in metrics:
            return None
        metrics[key] = value

    if set(metrics) != _REQUIRED_METRICS:
        return None
    return metrics


def cvss_v31_base(vector: str) -> Tuple[float, str]:
    """把 CVSS v3.1 向量串算成 (基础分, 严重级别)。

    只处理基础度量组（Base）：AV/AC/PR/UI/S/C/I/A。
    时间/环境度量组（Temporal/Environmental）不在本次范围。
    无法解析时返回 (0.0, "None")，**不抛异常**（报告链不能因为一行脏数据就崩）。
    """
    metrics = _parse_base_vector(vector)
    if metrics is None:
        return INVALID

    scope_changed = metrics["S"] == "C"
    pr_weight = (_PR_WEIGHT_CHANGED if scope_changed else _PR_WEIGHT_UNCHANGED)[metrics["PR"]]

    iss = 1.0 - ((1.0 - _CIA_WEIGHT[metrics["C"]]) * (1.0 - _CIA_WEIGHT[metrics["I"]]) * (1.0 - _CIA_WEIGHT[metrics["A"]]))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * _AV_WEIGHT[metrics["AV"]] * _AC_WEIGHT[metrics["AC"]] * pr_weight * _UI_WEIGHT[metrics["UI"]]

    # 无任何影响（C/I/A 全为 N）时基础分定义为 0，不进 Roundup
    if impact <= 0.0:
        return (0.0, "None")

    if scope_changed:
        raw = min(1.08 * (impact + exploitability), 10.0)
    else:
        raw = min(impact + exploitability, 10.0)

    score = roundup(raw)
    return (score, severity_from_score(score))
