# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""钓鱼域名仿冒判定引擎 —— `core/phishing_domain.py` 的**生产接线**。

为什么存在
----------
`core/phishing_domain.py`（同形字 / punycode / 打字错误三种仿冒手法判定）此前是
**孤岛**：判定逻辑齐全、`core/data/phishing_brands.yaml` 数据齐全，但**全仓没有一个
`.py` import 它**（AST 实测）。本模块是它的**唯一生产调用点**：调度层按目标级
（`global_scan`）任务把本引擎调起，对扫描目标的主机名做一次纯离线判定。

调度链（"注册 ≠ 接线"的对照物，逐跳可查）
------------------------------------------
  `phases_taskgen` 的 `global_engines` 静态登记 `phishing_domain`
    -> 发 `{"type": "global_scan", "engine": "phishing_domain"}` 任务
    -> `phases_executor._execute_global_scan`
    -> `engine.scan(target, session, **kwargs)`  ← 本模块的 `scan()`

⛔ 铁律（与 `core/phishing_domain.py` 同源，破一条即作废）
---------------------------------------------------------
1. **零网络**：本模块只做字符串 / Unicode 运算。绝不 import `requests` / `httpx` /
   `socket` / `dns` / `aiohttp` / `urllib`；`scan()` 形参里的 `session` 只是为满足
   `BaseEngine.scan` 契约，**一次都不使用** —— 不发任何 DNS/HTTP 请求、不外传数据。
   （闸门按 **AST** 数 import，不做文本搜索：本 docstring 自己就在讨论这些词。）
2. **证据必须是码点**：finding 的 `evidence` 里必须出现 `U+XXXX ... -> U+XXXX ...`
   形态的"哪个码点被换成哪个码点"，**不允许只给相似度分数**。判定模块已产出该明细，
   本引擎原样透传；只有 punycode 这类"解码后无同形字替换"的边界形态没有明细，
   此时补一份**标签自身的非 ASCII 码点清单**兜底 —— 依旧是码点，不是分数。
3. **不伪造调用点**：本引擎不是"只被测试调用"的摆设。它静态落在
   `phases_taskgen.global_engines` 里（不是只塞 `__all__`、不是 `if False:`），
   `tests/test_phishing_domain.py` 用 AST 把这一条钉住。

目标型还是样本型？
------------------
**目标型**：它吃扫描 target（URL / 主机名），故 `requires_artifact` 保持默认 `False`，
会进覆盖率兜底池 —— 与 `re_static` / `mobile_static`（只吃本地样本路径）语义相反。
"""

from __future__ import annotations

import unicodedata
from typing import Dict, List, Optional

from vulnclaw.core.logger import logger
from vulnclaw.core.phishing_domain import detect_impersonation
from vulnclaw.engines.base import BaseEngine

__all__ = ["PhishingDomainEngine", "host_of", "FINDING_PREFIX"]

#: finding type 前缀（报告与守卫都按它识别本引擎产出）。
#: 完整 type = `钓鱼域名仿冒-{kind}-{brand}` —— 带上 kind 与 brand 是**去重必需**：
#: 全项目去重键是 `(url, parameter, type, method)`，而同一域名上可以同时命中
#: "子域是 homoglyph + 主域是 typosquat"（同 brand、同 url、同 method），
#: 若 type 只写固定前缀，后者会被前置去重整条丢掉。
FINDING_PREFIX = "钓鱼域名仿冒"


def host_of(target: object) -> str:
    """从扫描 target 取出主机名（URL / 裸主机 / 带端口 / 带用户信息 / IPv6 字面量）。

    纯字符串运算，**刻意不 import `urllib.parse`**：本模块与判定模块同属"零网络
    依赖面"，不给 AST 闸门留任何灰区（`urllib` 也在闸门的禁用清单里）。
    """
    raw = str(target or "").strip().lower()
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    raw = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in raw:  # 去用户信息（user:pass@host:port）
        raw = raw.rsplit("@", 1)[1]
    if raw.startswith("["):  # IPv6 字面量 [::1]:8080
        end = raw.find("]")
        raw = raw[1:end] if end != -1 else raw[1:]
    elif raw.count(":") == 1:  # host:port（裸 IPv6 的冒号多于一个，不动）
        raw = raw.rsplit(":", 1)[0]
    return raw.strip().strip(".")


def _confidence_label(value: object) -> str:
    """判定模块的 0~1 置信度 -> 报告侧统一使用的 high/medium/low。"""
    try:
        score = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        score = 0.0
    if score >= 0.85:
        return "high"
    if score >= 0.6:
        return "medium"
    return "low"


def _label_codepoints(label: object) -> str:
    """标签里非 ASCII 字符的码点明细（evidence 兜底形态，仍是码点而非分数）。"""
    items = [
        "'%s' U+%04X %s" % (ch, ord(ch), unicodedata.name(ch, "UNKNOWN"))
        for ch in str(label or "")
        if not ch.isascii()
    ]
    return "、".join(items)


class PhishingDomainEngine(BaseEngine):
    """域名仿冒判定引擎（目标级 / scan 型）。

    `check()` 留空桩：域名仿冒是"按主机判定"的，与参数无关
    （与 `SubdomainTakeoverEngine` 同型）。
    """

    name = "phishing_domain"
    description = (
        "钓鱼域名仿冒判定（同形字 / punycode / 打字错误）——"
        "纯 Unicode 字符串运算，零 DNS/HTTP 请求，证据给出具体码点映射"
    )
    priority_params: List[str] = []
    max_payloads = 0

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: object,
        parsed_query: str,
        session,
        **kwargs,
    ) -> Optional[Dict]:
        # scan 型引擎：判定面是主机名而不是参数，check 留空桩（不产出、不发请求）。
        return None

    @staticmethod
    def _finding(target: str, host: str, hit: Dict) -> Dict:
        """把 `core.phishing_domain` 的一条命中翻译成标准 finding。

        evidence 原样透传判定模块的可解释证据串（内含 `U+XXXX -> U+XXXX`）；
        万一该条命中没有码点明细（punycode 边界形态），补标签自身的非 ASCII 码点清单。
        """
        kind = str(hit.get("kind") or "")
        brand = str(hit.get("brand") or "")
        brand_name = str(hit.get("brand_name") or brand)
        label = str(hit.get("label") or "")
        evidence = str(hit.get("evidence") or "").strip()
        if "U+" not in evidence:
            detail = _label_codepoints(label)
            if detail:
                evidence = "；".join([p for p in (evidence, "标签非 ASCII 码点：%s" % detail) if p])
        return {
            "url": str(target),
            "method": "STATIC",
            "type": "%s-%s-%s" % (FINDING_PREFIX, kind, brand),
            "parameter": brand,
            "severity": str(hit.get("severity") or "").strip() or "Medium",
            "confidence": _confidence_label(hit.get("confidence", 0.0)),
            "evidence": evidence,
            # ---- 供报告/AI 复核直接消费的结构化证据（不改变上面的兼容字段）----
            "host": host,
            "impersonated_brand": brand,
            "brand_name": brand_name,
            "brand_category": str(hit.get("category") or ""),
            "match_kind": kind,
            "match_label": label,
            "match_domain": str(hit.get("domain") or host),
            "match_distance": hit.get("distance", 0),
            "match_confidence": hit.get("confidence"),
            "substitutions": list((hit.get("details") or {}).get("substitutions") or []),
            "recommendation": (
                "域名 `%s` 疑似仿冒 `%s`（%s）；请人工核实归属，"
                "必要时对该域名做拦截/封禁或提交滥用举报。" % (host, brand_name, kind)
            ),
        }

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        """对目标主机名做一次**纯离线**仿冒判定。

        ⚠️ `session` 一行都不用：本引擎不发任何请求（见模块 docstring 铁律 1）。
        """
        findings: List[Dict] = []
        host = host_of(target)
        if not host:
            # 取不到主机名 = 本次判定不可能有结论，必须可见（不静默空转）。
            logger.warning("phishing_domain: 目标里取不到主机名，跳过判定: %r", target)
            return findings
        try:
            hits = detect_impersonation(host)
        except Exception as exc:  # noqa: BLE001 - 判定通道不得把异常抛给调度层
            logger.warning("phishing_domain: 域名仿冒判定异常，按不命中处理: %s", exc)
            return findings
        for hit in hits or []:
            if isinstance(hit, dict):
                findings.append(self._finding(str(target), host, hit))
        return findings
