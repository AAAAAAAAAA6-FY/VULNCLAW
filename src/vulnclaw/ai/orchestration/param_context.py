# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# ai/orchestration/param_context.py
"""
参数权限上下文数据层 —— ASTRA 路线图第③阶段落地（先脱离主链路独立成型）。

设计文档：docs/design/ASTRA_NEXT_PHASE_ROADMAP.md 第③节
"建设有状态的参数与权限探索"。核心口径（原文摘引）：

- 参数发现的产物不应只是参数名集合，而应包含：
  端点 + 方法 + 参数位置 + 类型候选 + 来源
  + 身份上下文 + 资源归属 + 所需业务状态 + 实测状态。
- 参数状态至少区分：模型猜测、观测到、实际发送过、被服务端接受、
  对业务结果产生影响。响应自述是候选来源，不能自动证明参数存在或可控。
- 对返回 200 但内容为错误页、公开共享资源、缓存响应等负例不作确认。
- 参数发现按"新增且验证有效的输入"计分，不能按生成候选数计分。

本模块是纯数据层 + 纯函数（不 import settings / 不发网络请求 / 不落盘），
阶段③字段全集与五分档先行落地；与 taskgen / orchestrator 的主链接线属
后续轮次。新增配置为零（防幽灵配置守卫友好：本文件不读任何 settings）。
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field, fields
from typing import Any, Dict, Iterable, List, Optional

__all__ = [
    "ParamStatus",
    "STATUS_ORDER",
    "upgrade",
    "ParamContext",
    "score_discovery",
    "is_negative_case",
    "ERROR_PAGE_PATTERNS",
    "PUBLIC_RESOURCE_PATTERNS",
    "SHARED_CACHE_MARKERS",
]

# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------

try:
    from enum import StrEnum as _StrEnum
except ImportError:  # pragma: no cover - Compatible with older interpreters
    from enum import Enum as _Enum

    class _StrEnum(str, _Enum):
        def __str__(self) -> str:  # noqa: D105 - Consistent with StrEnum behavior
            return str(self.value)


class ParamStatus(_StrEnum):
    """参数生命周期五分档（ASTRA ③：模型猜测/观测到/发送过/被接受/产生影响）。"""

    GUESSED = "guessed"
    OBSERVED = "observed"
    SENT = "sent"
    ACCEPTED = "accepted"
    IMPACTING = "impacting"


STATUS_ORDER: Dict[str, int] = {
    ParamStatus.GUESSED.value: 0,
    ParamStatus.OBSERVED.value: 1,
    ParamStatus.SENT.value: 2,
    ParamStatus.ACCEPTED.value: 3,
    ParamStatus.IMPACTING.value: 4,
}


def upgrade(current: "ParamStatus | str | None", target: "ParamStatus | str") -> ParamStatus:
    """单向升级到 ``target``：只升不降，返回二者中更强的档位。

    规则（ASTRA ③）：
    - target 强于 current → 升到 target；
    - target 弱于等于 current → 维持 current（含传入 None 时取 target 本身）；
    - 未知字符串值 → ValueError（静默夹住未知状态会伪造证据强度）。

    >>> upgrade("guessed", "accepted").value
    'accepted'
    >>> upgrade("accepted", "guessed").value
    'accepted'
    >>> upgrade(None, "observed").value
    'observed'
    """
    tgt = ParamStatus(target)
    if current is None:
        return tgt
    cur = ParamStatus(current)
    return tgt if STATUS_ORDER[tgt.value] > STATUS_ORDER[cur.value] else cur


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------

#: Valid values for `location` (loose agreement: modules only define enum literals, wiring layer generates valid values)
PARAM_LOCATIONS = ("query", "path", "header", "cookie", "body_json", "body_form", "body_multipart")


@dataclass
class ParamContext:
    """单个参数（或参数候选）的第③节字段全集。

    字段与 ASTRA ③ 一一对应：

    - ``endpoint`` / ``method`` / ``location`` —— 端点 + 方法 + 参数位置
    - ``type_candidates`` —— 类型候选（按先验排序，如 ["int", "string"]）
    - ``source`` —— 来源（如 "js_analysis" / "wordlist" / "llm" / "response_echo"）
    - ``identity_context`` —— 身份上下文（该参数在什么身份下被观测/测试）
    - ``resource_owner`` —— 资源归属（资源属于哪个主体，IDOR 四腿之一）
    - ``business_state`` —— 所需业务状态（如 "order_paid"）
    - ``measured_status`` —— 实测状态（观测记录；与 ``status`` 解耦，
      status 是证据分档，measured_status 是人类可读的事实描述）
    - ``status`` —— 五分档证据状态（ParamStatus）
    """

    endpoint: str
    method: str
    location: str
    type_candidates: List[str] = field(default_factory=list)
    identity_context: Dict[str, Any] = field(default_factory=dict)
    resource_owner: Optional[str] = None
    business_state: Optional[str] = None
    measured_status: Optional[str] = None
    status: str = ParamStatus.GUESSED.value
    source: str = ""

    def __post_init__(self) -> None:
        self.status = ParamStatus(self.status).value

    # ------------------------------------------------------------------ #
    def _norm_status(self) -> ParamStatus:
        return ParamStatus(self.status)

    def promote_to(self, target: "ParamStatus | str") -> ParamStatus:
        """就地单向升级；返回升级后的实际档位（只升不降）。"""
        new_status = upgrade(self.status, target)
        self.status = new_status.value
        return new_status

    # ------------------------------------------------------------------ #
    def to_dict(self) -> Dict[str, Any]:
        """dataclass 字段 → 普通字典（ParamStatus 也落成 str）。"""
        data = asdict(self)
        data["status"] = ParamStatus(self.status).value
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ParamContext":
        """dict → ParamContext。未知键忽略（向前兼容），status 容错归一。"""
        valid = {f.name for f in fields(cls)}
        kwargs = {k: v for k, v in dict(data).items() if k in valid}
        return cls(**kwargs)

    def key(self) -> str:
        return f"{self.method.upper()} {self.endpoint}#{self.location}"


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------

_EFFECTIVE_MIN = STATUS_ORDER[ParamStatus.ACCEPTED.value]


def score_discovery(
    contexts: Iterable["ParamContext | str"],
    *,
    known: Optional[Iterable[str]] = None,
    key_of: Any = None,
) -> Dict[str, Any]:
    """参数发现计分 —— 只按"新增且验证有效"计分，生成候选数不计分。

    ASTRA ③ 口径原文：参数发现按"新增且验证有效的输入"计分，
    不能按生成候选数计分。

    规则：
    - 一条 ParamContext 只有当 ``status`` 达到 accepted / impacting 才计 1 分/条；
    - 与 ``known``（既有清单）重复的键不算"新增"，不计分；
    - guessed / observed / sent 一律 0 分（候选数只出现在 candidates 字段）。

    参数
    ----
    contexts:
        ParamContext 序列；也兼容直接传 status 字符串（灰度期旧口径产物）。
    known:
        既有已计分键集合（缺省视为空 ⇒ 全部视为新增）。
    key_of:
        可选键函数（元素 -> str）；缺省对 ParamContext 用 ``ctx.key()``，
        对字符串用其本身。

    返回
    ----
    {"score": n, "effective": [key, ...], "candidates": m}
    - score: 有效分（新增且验证有效的条数）
    - effective: 得到分的键（按首次出现顺序）
    - candidates: 生成候选总数（**不计分**，只做漏斗统计）
    """
    known_keys = {k for k in (known or ())}
    effective: List[str] = []
    seen_in_batch: set = set()
    candidates = 0
    for item in contexts or ():
        if item is None:
            continue
        candidates += 1
        if key_of is not None:
            k = key_of(item)
            status = item if isinstance(item, str) else getattr(item, "status", "")
        elif isinstance(item, str):
            k = item
            status = item
        elif isinstance(item, ParamContext):
            k = item.key()
            status = item.status
        else:
            k, status = item[0], getattr(item[1], "value", item[1]) if not isinstance(item[1], str) else item[1]
        if k in known_keys or k in seen_in_batch:
            continue
        seen_in_batch.add(k)
        try:
            rank = STATUS_ORDER[ParamStatus(status).value]
        except (ValueError, KeyError, AttributeError):
            continue
        if rank >= _EFFECTIVE_MIN:
            effective.append(k)
    return {
        "score": len(effective),
        "effective": effective,
        "candidates": candidates,
    }


# ---------------------------------------------------------------------------
# Negative gate: 200 error pages / public shared resources / public cache shell ⇒ must not be confirmed
# ---------------------------------------------------------------------------

ERROR_PAGE_PATTERNS: List[str] = [
    r"access\s*denied",
    r"permission\s*denied",
    r"forbidden",
    r"not\s*found",
    r"40[34]\s*error",
    r"\b40[34]\b\s*[—-]?\s*(error|page)?",
    r"unauthorized",
    r"authentication\s*required",
    r"please\s*(log|sign)\s*in",
    r"请先登录",
    r"登录页",
    r"权限不足",
    r"页面不存在",
    r"访问被拒绝",
    r"系统错误",
    r"服务器错误",
    r"\bexception\b",
    r"traceback\s*\(",
    r"stack\s*trace",
    r"invalid\s*(request|parameter|token|signature)",
]

PUBLIC_RESOURCE_PATTERNS: List[str] = [
    r"public\s*(resource|file|data)",
    r"shared\s*(resource|file|document)",
    r"/public/",
    r"/shared/",
    r"/uploads?/common/",
    r"/static/",
    r"/robots\.txt",
    r"/sitemap\.xml",
    r"common\s*download",
    r"公开资源",
    r"共享文件",
    r"无需权限",
]

SHARED_CACHE_MARKERS: List[str] = [
    r"x-?cache:\s*(hit|cached)",
    r"age:\s*\d+",
    r"cf-?cache-status:\s*(hit|hit-timeout)",
    r"cdn-?cache",
    r"from\s*cache",
    r"cached\s*response",
    r"\bcache\b[:\s]*\bhit\b",
    r"etag\s*[=:]\s*\"",
    r"命中缓存",
    r"缓存响应",
]

_NEGATIVE_COMPILED = [
    (re.compile("|".join(ERROR_PAGE_PATTERNS), re.IGNORECASE), "error_page"),
    (re.compile("|".join(PUBLIC_RESOURCE_PATTERNS), re.IGNORECASE), "public_resource"),
    (re.compile("|".join(SHARED_CACHE_MARKERS), re.IGNORECASE), "shared_cache"),
]


def is_negative_case(
    resp_status: Optional[int],
    resp_text: str,
    url_context: str = "",
) -> bool:
    """负例闸（纯函数）：三类负例命中任意一类 ⇒ True，不得确认。

    ASTRA ③ 口径原文：对返回 200 但内容为错误页、公开共享资源、
    缓存响应等负例不作确认。

    判定项（模式列表为模块级常量，可扩展）：
    1. 200 错误页：resp_status 为 2xx 但 ``resp_text``（或 ``url_context``）
       命中 ``ERROR_PAGE_PATTERNS``；
    2. 公开共享资源：命中 ``PUBLIC_RESOURCE_PATTERNS``（人人可见的共享体，
       与身份/归属无关，测不出越权差异）；
    3. 缓存公共壳：命中 ``SHARED_CACHE_MARKERS``（响应与请求参数无关的
       共享内容，参数无效也会得到同样响应）。

    参数
    ----
    resp_status: HTTP 状态码；None/0 视为未知（未知状态码本身不判负，看文本）。
    resp_text:   响应文本；调用方可将响应头一并拼入。
    url_context: 请求 URL / 上下文提示，也参与模式匹配。

    返回
    ----
    True = 负例（不得确认为有效实验证据）；False = 未命中已知负例。
    """
    haystack_parts = [resp_text or "", url_context or ""]
    status_is_2xx = bool(resp_status) and 200 <= int(resp_status) < 300

    for compiled, kind in _NEGATIVE_COMPILED:
        for part in haystack_parts:
            if not part:
                continue
            if compiled.search(part):
                if kind == "error_page" and not (status_is_2xx or not resp_status):
                    continue
                return True
    return False
