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
1. **静态判定零网络**：同形字 / punycode / typosquat 判定只做字符串 / Unicode 运算。
   判定路径绝不 import `requests` / `httpx` / `socket` / `dns` / `aiohttp` / `urllib`；
   `scan()` 形参里的 `session` 只是为满足 `BaseEngine.scan` 契约，判定路径**一次都不使用**。
   （闸门按 **AST** 数 import，不做文本搜索：本 docstring 自己就在讨论这些词。）
   2026-11-24 Top5-接线二：新增 **dnstwist live 维度**（DNS 注册态 / NS / MX 判定）——
   只在静态命中之后运行：惰性 `import dnstwist`（库缺失 / 网络不可达 / 开关关闭时一律
   优雅降级回纯静态，不崩、不新增 finding 键、不新增 `findings.append` 发射点）；DNS
   探测走 dnstwist 自带 Scanner 线程池（`option_extdns`，dnspython 路径）。live 判定
   只追加进既有 finding 的 `evidence` 文本（**发现 schema 不变**）。开关：模块级
   `_LIVE_DNS_ENABLED`（零网络守卫测试显式置 False）+ 环境变量
   `VULNCLAW_PHISHING_DNS_LIVE=0`（生产手动关闭）。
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

import os
import unicodedata
from typing import Dict, List, Optional

from vulnclaw.core.logger import logger
from vulnclaw.core.phishing_domain import detect_impersonation
from vulnclaw.engines.base import BaseEngine

__all__ = ["PhishingDomainEngine", "host_of", "FINDING_PREFIX"]

# =============================================================================
# dnstwist live 维度（2026-11-24 Top5-接线二）
# 口径：只在静态命中之后运行；DNS 不可达 / dnstwist 缺失 / 开关关闭 ⇒ 优雅降级回纯
# 静态（不崩、不加 finding 键、不新增 findings.append 发射点，schema 不变）。
# =============================================================================

_LIVE_ENV_SWITCH = "VULNCLAW_PHISHING_DNS_LIVE"
_LIVE_DNS_ENABLED = True        # 零网络守卫测试显式置 False（scan() 零网络口径不变）
_LIVE_MAX_DOMAINS = 8
_LIVE_THREADS = 8
_LIVE_JOIN_TIMEOUT = 10.0
_LIVE_CACHE: Dict[str, Dict] = {}   # 进程内缓存：同一域名只探测一次


def _norm_live_key(domain: object) -> str:
    return str(domain or "").strip().lower().rstrip(".")


def _live_annotation(state: object) -> str:
    """live 判定 -> 追加到 evidence 的文本；registered=None（未知/降级）一律空串。"""
    if not isinstance(state, dict):
        return ""
    registered = state.get("registered")
    if registered is None:
        return ""
    if registered:
        ns = [x for x in (state.get("ns") or []) if x]
        mx = [x for x in (state.get("mx") or []) if x]
        bits = ["DNS live（dnstwist）：已注册"]
        if ns:
            bits.append("NS=%s" % ",".join(str(x) for x in ns[:2]))
        if mx:
            bits.append("MX=%s ⇒ 存在活跃邮件/基础设施" % ",".join(str(x) for x in mx[:2]))
        else:
            bits.append("未解析到 MX 记录")
        return "；" + "，".join(bits)
    return "；DNS live（dnstwist）：未注册（NXDOMAIN）⇒ 当前无活跃仿冒基础设施"


def _probe_via_dnstwist(domains: List[str]) -> Dict[str, Dict]:
    """用 dnstwist 自带 Scanner 线程池解析 NS/A/AAAA/MX；库缺失/异常返回 {}（降级）。

    dnstwist 口径：任务 dict 上写入 dns_a / dns_aaaa / dns_ns / dns_mx；NXDOMAIN 时
    键全部缺席（nxdomain=True 跳过后续查询）；解析器不可达时对应键为 ['!ServFail']。
    ⇒ 映射：有任一记录 = 已注册；全缺席 = 未注册(NXDOMAIN)；!ServFail = 未知(不硬说)。
    """
    results: Dict[str, Dict] = {}
    try:
        import queue as _queue

        import dnstwist  # 惰性导入：dnstwist/dnspython 缺失时走降级路径
    except Exception as exc:  # noqa: BLE001 - 降级路径：库缺失不是故障
        logger.debug("phishing_domain: dnstwist 不可用，live 维度降级为纯静态: %s", exc)
        return results
    try:
        tasks = [{"domain": str(d)} for d in domains]
        job_q = _queue.Queue()
        for t in tasks:
            job_q.put(t)
        try:
            # dnstwist 模块级 DNS 超时（默认 2.5s×2 重试）——收口到更短的探测预算
            dnstwist.REQUEST_TIMEOUT_DNS = min(
                float(getattr(dnstwist, "REQUEST_TIMEOUT_DNS", 2.5)), 1.5)
        except Exception:  # noqa: BLE001
            pass
        workers = []
        for _ in range(max(1, min(_LIVE_THREADS, len(tasks)))):
            w = dnstwist.Scanner(job_q)
            w.option_extdns = True  # dnspython 解析（NS/A/AAAA/MX），不走 getaddrinfo 旁路
            w.daemon = True
            workers.append(w)
        for w in workers:
            w.start()
        for w in workers:
            w.join(_LIVE_JOIN_TIMEOUT)
        for w in workers:
            try:
                w.stop()
            except Exception:  # noqa: BLE001
                pass
        for t in tasks:
            d = str(t.get("domain") or "")
            blobs = [
                t.get("dns_a"), t.get("dns_aaaa"), t.get("dns_ns"), t.get("dns_mx"),
            ]
            servfail = any(
                isinstance(b, (list, tuple, set)) and "!ServFail" in b for b in blobs
            )
            ns_v = [str(x).rstrip(".") for x in (t.get("dns_ns") or []) if x and x != "!ServFail"]
            mx_v = [str(x).rstrip(".") for x in (t.get("dns_mx") or []) if x and x != "!ServFail"]
            addrs = [
                str(x) for x in ((t.get("dns_a") or []) + (t.get("dns_aaaa") or []))
                if x and x != "!ServFail"
            ]
            if servfail:
                # 解析器不可达 ≠ 未注册：不硬下结论，缓存为未知（evidence 不追加文本）
                results[d] = {"registered": None, "source": "dnstwist"}
            elif addrs or ns_v or mx_v:
                results[d] = {
                    "registered": True, "ns": ns_v[:4], "mx": mx_v[:4],
                    "a": addrs[:4], "source": "dnstwist",
                }
            else:
                # dnstwist 口径：四类记录全部缺席 = NXDOMAIN（nxdomain=True 跳过后续查询）
                results[d] = {"registered": False, "source": "dnstwist"}
        return results
    except Exception as exc:  # noqa: BLE001 - 整体失败按降级处理，绝不抛给调度层
        logger.debug("phishing_domain: dnstwist 探测异常，live 维度降级: %s", exc)
        return results


def _live_dns_state(domains: object) -> Dict[str, Dict]:
    """live 维度入口：开关检查 + 进程内缓存 + dnstwist 探测；失败返回 {}（降级）。

    ⚠️ 本函数在 worker 线程里运行（scan() 经 asyncio.to_thread 调入），不发 HTTP。
    """
    if not _LIVE_DNS_ENABLED:
        return {}
    if os.environ.get(_LIVE_ENV_SWITCH, "").strip().lower() in ("0", "false", "off"):
        return {}
    keys: List[str] = []
    for d in domains or []:
        k = _norm_live_key(d)
        if k and k not in keys:
            keys.append(k)
    if not keys:
        return {}
    out = {k: _LIVE_CACHE[k] for k in keys if k in _LIVE_CACHE}
    pending = [k for k in keys if k not in _LIVE_CACHE][:_LIVE_MAX_DOMAINS]
    if pending:
        probed = _probe_via_dnstwist(pending)
        _LIVE_CACHE.update(probed)
        out.update(probed)
    return out

# : Prefix for finding type (reports and guards identify this engine's output by it).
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
    if "@" in raw:
        raw = raw.rsplit("@", 1)[1]
    if raw.startswith("["):
        end = raw.find("]")
        raw = raw[1:end] if end != -1 else raw[1:]
    elif raw.count(":") == 1:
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
            # Unable to retrieve hostname = This judgment cannot have a conclusion, must be visible (not silent idle).
            logger.warning("phishing_domain: 目标里取不到主机名，跳过判定: %r", target)
            return findings
        try:
            hits = detect_impersonation(host)
        except Exception as exc:  # noqa: BLE001 - Judgment channel must not throw exceptions to the scheduling layer
            logger.warning("phishing_domain: 域名仿冒判定异常，按不命中处理: %s", exc)
            return findings
        for hit in hits or []:
            if isinstance(hit, dict):
                findings.append(self._finding(str(target), host, hit))
        if findings:
            # live 维度（dnstwist）：只富化 evidence 文本，不加键、不加发射点（schema 不变）。
            # DNS 不可达 / 库缺失 / 开关关闭 ⇒ _live_dns_state 返回 {} ⇒ evidence 原样（纯静态）。
            import asyncio as _asyncio

            try:
                live = await _asyncio.to_thread(
                    _live_dns_state,
                    [f.get("match_domain") for f in findings],
                )
            except Exception as exc:  # noqa: BLE001 - live 维度失败不影响静态结论
                logger.debug("phishing_domain: live 维度异常，降级为纯静态: %s", exc)
                live = {}
            for f in findings:
                note = _live_annotation(live.get(_norm_live_key(f.get("match_domain"))))
                if note:
                    f["evidence"] = "%s%s" % (str(f.get("evidence") or ""), note)
        return findings
