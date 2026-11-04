# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""severity 归一化**唯一入口**（2026-11-02 收口）。

背景：全仓 severity 字符串曾有三种变体（标准 Title ``Critical`` / 小写
``high`` / 全大写 ``HIGH``），且多个模块各自为政地实现了归一化（大小写
映射表互不一致：有的未知值归 ``Info``、有的保持原样、有的输出全大写）。
本模块把"severity 字符串 → 标准档位"收敛为**一个函数**：
:meth:`canonical_severity`。

标准档位（Title 形态）::

    Critical / High / Medium / Low / Info

设计约束：

* **纯叶子模块**——不 import 任何项目内模块，谁 import 本模块都不会引入
  循环依赖（vulnspec 包内 model/builtin/runner 均可安全引用）。
* 输入宽容：接受 ``None`` / 空串 / 带空白 / 任意大小写 / 中文档位
  （严重/高/中/低/信息）。
* **未识别的值返回字符串 ``"UNKNOWN"``**（不是 ``None``、不抛异常）——
  调用方必须显式决定未知档位的兜底语义（例如报告层兜底 ``Info`` 以保证
  "卡片合计 == 漏洞总数"）。
* ``informational`` / ``none`` / ``unknown`` 是行业惯用的"可识别别名"，
  归 ``Info``（与报告层既有契约一致）；真正的垃圾输入（``"P1"`` 等）
  才落 ``UNKNOWN``。
"""

from __future__ import annotations

#: 标准五档（Title 形态，大小写敏感契约）。
SEVERITY_LEVELS = ("Critical", "High", "Medium", "Low", "Info")

#: 归一映射表（键 = ``str(value).strip().upper()`` 后的形态；中文键无大小写
#: 形态、直接命中）。值恒为标准五档之一。
_SEVERITY_CANON = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
    "INFO": "Info",
    # 行业惯用别名（OSV / trivy / npm audit 等源数据里的形态）
    "INFORMATIONAL": "Info",
    "NONE": "Info",
    "UNKNOWN": "Info",
    "MODERATE": "Medium",   # npm audit 风格的"中危"
    # 中文档位（历史报告数据里出现过）
    "严重": "Critical",
    "高": "High",
    "中": "Medium",
    "低": "Low",
    "信息": "Info",
}

__all__ = ["SEVERITY_LEVELS", "canonical_severity"]


def canonical_severity(value: object) -> str:
    """把任意形态的 severity 归一到标准五档（Title）。

    >>> canonical_severity("high")
    'High'
    >>> canonical_severity(" HIGH ")
    'High'
    >>> canonical_severity("moderate")
    'Medium'
    >>> canonical_severity("严重")
    'Critical'
    >>> canonical_severity(None)
    'UNKNOWN'
    >>> canonical_severity("P1")
    'UNKNOWN'

    未识别的值返回字符串 ``"UNKNOWN"``——调用方自行决定兜底语义。
    """
    try:
        key = str(value or "").strip().upper()
    except Exception:  # noqa: BLE001 - 归一化绝不抛异常，垃圾输入归 UNKNOWN
        return "UNKNOWN"
    return _SEVERITY_CANON.get(key, "UNKNOWN")
