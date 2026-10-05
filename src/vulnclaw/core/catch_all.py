# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""SPA catch-all 探测：区分「真存在的路径」与「SPA 兜底页」。

见 docs/records/incidents/2026-09-21-oauth-false-positives.md —— 为什么需要（用户质疑
"不可能没有真实漏洞"的排查副产品）：SPA 大站对**任意猜测路径**都返回同一份兜底首页
（实测 pornbox：`/oauth/authorize` 与 `/authorize` 响应体 sha256 完全相同、与瞎编路径
仅差 1B）⇒ 基于"路径猜测 + 200 + 关键词"的判据全线误中，一轮 22 条报告里 12 条出自
这一个根因。

**用法（纪律，留在本文件）**：为每个 host 取一次"随机不存在路径"的响应基线
（status/长度/sha256/类型），TTL 缓存；
候选响应与基线同签名即判 catch-all（= 路径不存在），调用方应跳过产出 finding。

**fail-open 红线**：任何异常都返回 `False`（宁可不判定，也绝不误杀真 finding）。
网络请求一律短超时 + 单次，不重试，避免拖慢引擎。
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from vulnclaw.core.logger import logger

__all__ = ["get_baseline", "matches_baseline", "is_catch_all", "invalidate",
           "record_suppressed", "get_suppressed",
           "fingerprint_urls", "same_content_groups", "fold_plan"]

_BASELINES: Dict[str, Dict[str, Any]] = {}
_TTL_S = 600.0
_HTML_HINTS = ("text/html", "application/xhtml")

# 被 catch-all 抑制的记录（供报告"待复核台账"汇总 —— 抑制不能是静默的；
# 复核 AI 需要知道"哪些路径因为被判兜底页而没产出"，才能判断是否误抑制）。
_SUPPRESSED: Dict[str, List[str]] = {}


def record_suppressed(url: str, family: str = "") -> None:
    """登记一次 catch-all 抑制（host → 被抑制路径列表）。异常静默。"""
    try:
        key = _host_key(url)
        _SUPPRESSED.setdefault(key, []).append(str(url)[:200] if not family
                                               else f"{family}:{str(url)[:180]}")
    except Exception:  # noqa: BLE001
        pass


def get_suppressed() -> Dict[str, List[str]]:
    """读取并清空抑制记录（报告前调用一次）。"""
    out = {k: list(v) for k, v in _SUPPRESSED.items()}
    _SUPPRESSED.clear()
    return out


def _host_key(url: str) -> str:
    try:
        p = urlparse(url if "://" in url else "https://" + url)
        return f"{p.scheme}://{p.netloc}"
    except Exception:  # noqa: BLE001
        return str(url or "").rstrip("/")


def _html_like(headers: Any) -> bool:
    try:
        ct = ""
        if isinstance(headers, dict):
            for k, v in headers.items():
                if str(k).lower() == "content-type":
                    ct = str(v).lower()
                    break
        return any(h in ct for h in _HTML_HINTS)
    except Exception:  # noqa: BLE001
        return True  # 判不出就当 HTML（严格模式），由调用方决定是否用


async def get_baseline(base_url: str, session=None, ttl_s: float = _TTL_S) -> Optional[Dict[str, Any]]:
    """取（并缓存）该 host 的"不存在路径"响应基线；失败返回 None（fail-open）。"""
    key = _host_key(base_url)
    if not key:
        return None
    now = time.time()
    hit = _BASELINES.get(key)
    if hit and (now - float(hit.get("ts") or 0)) < ttl_s:
        return hit
    probe = f"{key}/__vulnclaw_no_such_path__{os.urandom(4).hex()}"
    try:
        from vulnclaw.core.utils import async_get

        resp = await async_get(probe, session=session, timeout=6, no_retry=True)
        if isinstance(resp, tuple) and len(resp) >= 2:
            status, text = resp[0], resp[1] or ""
            headers = resp[2] if len(resp) > 2 else {}
        else:  # pragma: no cover - 兼容非元组返回
            status, text, headers = resp.status, await resp.text(), resp.headers
        body = str(text or "").encode("utf-8", "replace")
        base = {
            "key": key,
            "status": int(status or 0),
            "len": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
            "html": _html_like(headers),
            "ts": now,
            "probe": probe,
        }
        _BASELINES[key] = base
        logger.debug(
            "🧱 [catch-all] 基线: %s status=%s len=%d sha=%s html=%s",
            key, base["status"], base["len"], base["sha256"][:12], base["html"],
        )
        return base
    except Exception:  # noqa: BLE001 - fail-open：取不到基线就不做判定
        return None


def matches_baseline(baseline: Optional[Dict[str, Any]], status: Any, body: Any) -> bool:
    """候选响应是否与 catch-all 基线同签名（同状态 + 同长度或同哈希）。

    只在基线本身像 HTML 时才判（避免把 JSON API 的正常同长响应误判成兜底页）。
    长度容忍：≤2 字节或 0.5%（SPA 常把请求路径/查询原样嵌进页面 ⇒ 长度几乎相同但非严格相等）。
    """
    if not baseline or not baseline.get("html"):
        return False
    try:
        st = int(status or 0)
        if st != int(baseline.get("status") or 0):
            return False
        raw = (body if isinstance(body, (bytes, bytearray)) else str(body or "").encode("utf-8", "replace"))
        if hashlib.sha256(raw).hexdigest() == baseline.get("sha256"):
            return True
        blen = int(baseline.get("len") or 0)
        tol = max(2, int(blen * 0.005))
        return abs(len(raw) - blen) <= tol
    except Exception:  # noqa: BLE001 - fail-open
        return False


async def is_catch_all(base_url: str, status: Any = None, body: Any = None,
                       session=None, ttl_s: float = _TTL_S) -> bool:
    """候选响应是否为 SPA 兜底页（= 该路径实际不存在）。

    `status`/`body` 可传（调用方已拿到响应，省一次请求）；不传则仅取基线后由调用方比较。
    任何异常返回 False（fail-open，绝不误杀）。
    """
    try:
        # 保险：**站点根路径**永不判为兜底页。SPA 的兜底页往往就是首页本体（实测该目标
        # 首页与"不存在路径"响应同为 ~3497B / 同一份 HTML），若对 `/` 也判 catch-all，
        # 会把根 URL 上的正常检测一起压掉。本判定只服务"猜测路径是否真存在"这一种问法。
        try:
            _p = (urlparse(base_url).path or "/").strip() or "/"
            if _p == "/":
                return False
        except Exception:  # noqa: BLE001
            pass
        base = await get_baseline(base_url, session=session, ttl_s=ttl_s)
        if status is None or body is None:
            return False
        if matches_baseline(base, status, body):
            logger.info(
                "🧱 [catch-all] 判定为 SPA 兜底页（路径实际不存在）: %s status=%s len=%s",
                urlparse(str(base_url)).netloc or base_url, status,
                len(str(body or "").encode("utf-8", "replace")),
            )
            record_suppressed(base_url)
            return True
        return False
    except Exception:  # noqa: BLE001 - fail-open
        return False


def invalidate(base_url: str = "") -> None:
    """清缓存（测试用）：传空串清全部。"""
    if not base_url:
        _BASELINES.clear()
        return
    _BASELINES.pop(_host_key(base_url), None)


# ============================================================
# 内容指纹 / 同内容端点折叠（2026-09-22）
# ------------------------------------------------------------
# 实测动机（用户质疑"为什么每次扫描这么多数据 + nuclei 是否重复检测"）：
#   该目标对任意路径返回**同一份 SPA 骨架**（catch-all 基线即实证：`/oauth/authorize`
#   与 `/zzz-not-exist-99431` 响应逐字节一致）。而爬虫/端点池只做 **URL 级**去重
#   （`crawl_key`/`endpoint_key`），**没有内容级**去重 ⇒ 同一份内容的不同 URL 各自
#   生成参数级任务、各自被 85 个引擎检测、各自进 nuclei 目标清单（11 目标 × 13786
#   模板匹配 = 对同一内容重复跑 11 遍，每轮 240s 超时恒 0）。
#
# **保守红线**：同内容 ≠ 同攻击面（登录态下 `/a` 与 `/b` 可能共用 HTML 骨架但 IDOR/
#   越权面完全不同）⇒ 折叠只用于"把非代表端点**降级**到与 body 无关的检查"，代表端点
#   仍跑全量；且取不到指纹（非 HTML/超时/非 200）的 URL 一律**不参与折叠**（fail-open）。
# ============================================================

_FP_MIN_BODY = 64        # 太短的 body 不作为折叠依据（避免空页/重定向体误折叠）


async def fingerprint_urls(urls, session=None, limit: int = 64, concurrency: int = 4,
                           timeout: float = 6.0) -> Dict[str, str]:
    """并行取一批 URL 的**内容指纹**（响应体 sha256），返回 {url: sha256}。

    只对 `200 + HTML 类 + body ≥ 64B` 的响应给指纹；其余（非 200 / JSON / 二进制 /
    超时 / 异常）**不入表** ⇒ 调用方对缺失键的 URL 必须保守保留（不折叠）。
    """
    out: Dict[str, str] = {}
    todo = [str(u) for u in (urls or []) if u][:max(0, int(limit))]
    if not todo:
        return out
    sem = asyncio.Semaphore(max(1, int(concurrency)))

    async def _one(u: str) -> None:
        async with sem:
            try:
                from vulnclaw.core.utils import async_get

                resp = await async_get(u, session=session, timeout=timeout, no_retry=True)
                if isinstance(resp, tuple) and len(resp) >= 2:
                    status, text = resp[0], resp[1] or ""
                    headers = resp[2] if len(resp) > 2 else {}
                else:  # pragma: no cover - 兼容非元组返回
                    status, text, headers = resp.status, await resp.text(), resp.headers
                if int(status or 0) != 200 or not _html_like(headers):
                    return
                body = str(text or "").encode("utf-8", "replace")
                if len(body) < _FP_MIN_BODY:
                    return
                out[u] = hashlib.sha256(body).hexdigest()
            except Exception:  # noqa: BLE001 - fail-open：取不到指纹就不参与折叠
                return

    await asyncio.gather(*[_one(u) for u in todo], return_exceptions=True)
    return out


def same_content_groups(fp_map: Dict[str, str], min_group: int = 2) -> Dict[str, List[str]]:
    """按指纹分组，只返回成员数 ≥ `min_group` 的组（即"内容重复"的端点集合）。"""
    groups: Dict[str, List[str]] = {}
    for u, fp in (fp_map or {}).items():
        if not fp:
            continue
        groups.setdefault(str(fp), []).append(str(u))
    need = max(2, int(min_group))
    return {k: v for k, v in groups.items() if len(v) >= need}


def fold_plan(groups: Dict[str, List[str]]) -> Dict[str, str]:
    """生成折叠计划 `{被折叠 URL: 代表 URL}`。

    代表选取**稳定可复现**：组内按 (URL 长度, 字典序) 升序，第一个作代表
    （最短路径通常是最"通用"的那个，且排序与输入顺序无关）。
    """
    plan: Dict[str, str] = {}
    for _fp, members in (groups or {}).items():
        ordered = sorted([str(m) for m in members], key=lambda u: (len(u), u))
        if len(ordered) < 2:
            continue
        rep = ordered[0]
        for u in ordered[1:]:
            plan[u] = rep
    return plan
