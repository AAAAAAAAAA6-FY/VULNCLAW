# -*- coding: utf-8 -*-
"""目标反检测基线（2026-09-07）。

问题：SPA 大站（如 Audible）正常页面天生携带大量动态 UUID + 大体积响应，
按出厂固定阈值（uuid>15 / text>8000）会被误判为蜜罐/假404 → 指数退避 → 扫描停摆。

方案：扫描起步时对目标做少量采样，统计"正常页面"动态特征峰值，
推导判定阈值 = max(出厂默认, 峰值 x 余量系数)。零手动、量体定制。

优先级：用户显式配置 > 目标基线 > 出厂默认。
结果经模块级注册表全局可读 get_anti_scan_baseline()。
"""
import asyncio
import math
import re
import uuid
from dataclasses import dataclass
from typing import Optional

import aiohttp

from vulnclaw.core.logger import logger

_UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I
)
_PLACEHOLDER_RE = re.compile(
    r"\{\{[a-zA-Z_][a-zA-Z0-9_]*\}\}|__[a-zA-Z0-9]{16,}__|id=\"[a-zA-Z0-9]{20,}\""
)

DEF_UUID_TH = 15
DEF_MIN_TEXT = 8000
DEF_PLACEHOLDER_TH = 10


@dataclass
class AntiScanBaseline:
    """目标反检测基线快照。"""

    probed: bool = False
    uuid_threshold: int = DEF_UUID_TH
    min_text: int = DEF_MIN_TEXT
    placeholder_threshold: int = DEF_PLACEHOLDER_TH
    sample_max_uuid: int = 0
    sample_max_len: int = 0
    sample_max_placeholder: int = 0
    samples: int = 0
    fingerprint: str = ""


_baseline: Optional[AntiScanBaseline] = None
_ensure_attempted = False


def get_anti_scan_baseline() -> Optional[AntiScanBaseline]:
    """返回最近一次目标基线；未探测过返回 None。"""
    return _baseline


def _reset_baseline() -> None:
    global _baseline, _ensure_attempted
    _baseline = None
    _ensure_attempted = False


def _count_features(text: str) -> tuple:
    return (
        len(_UUID_RE.findall(text or "")),
        len(text or ""),
        len(_PLACEHOLDER_RE.findall(text or "")),
    )


async def detect_anti_scan_baseline(
    target: str,
    *,
    session=None,
    headers: Optional[dict] = None,
    concurrency: int = 2,
    samples: Optional[int] = None,
) -> AntiScanBaseline:
    """对目标做少量采样，统计动态特征峰值并推导判定阈值。

    采样点：目标根路径 + 少量随机不存在路径（覆盖"软404"响应特征）。
    阈值 = max(出厂默认, ceil(峰值 x 余量系数))；余量系数取 settings
    anti_scan_baseline_factor（默认 1.5），宁钝勿误（低误报政策）。

    见 docs/records/incidents/2026-09-08-spa-baseline-session-mismatch.md —— 必须复用运行时
    会话（带 auth cookie / Burp 出口）采样：此前用独立直连会话 ⇒ Audible 未登录拿到轻量页
    (uuid=2)，而运行时登录页有 426 个 UUID ⇒ 直接击穿阈值 ⇒ 全站误判蜜罐。现在调用方传入
    self.session，采样与运行时同通道同内容，阈值量体定制。
    """
    global _baseline
    from vulnclaw.config.settings import settings

    factor = float(settings.anti_scan_baseline_factor or 1.5)
    n = int(settings.anti_scan_baseline_samples or 6)
    n = max(1, n)

    close_session = False
    import aiohttp  # noqa: F401 Unified import here, directly available in _probe internal usage

    _sem = asyncio.Semaphore(max(1, min(concurrency, n)))
    try:
        if session is None:
            # 2026-11-17: shared-lane swap reverted -- the baseline sampler
            # owns its short-lived session (tests mock aiohttp.ClientSession).
            session = aiohttp.ClientSession()
            close_session = True
        pts = [target.rstrip("/")]
        for i in range(max(0, n - 1)):
            pts.append(target.rstrip("/") + "/" + uuid.uuid4().hex[:7])

        async def _probe(url: str):
            async with _sem:
                _kwargs = {"timeout": aiohttp.ClientTimeout(total=15)}
                if concurrency > 1:
                    _kwargs["allow_redirects"] = False
                resp = await asyncio.wait_for(
                    session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=15)),
                    timeout=15,
                )
                return resp

        max_u = max_l = max_p = 0
        ok = 0
        for p in pts[: n if n > 0 else 6]:
            try:
                resp = await asyncio.wait_for(
                    _probe(p), timeout=18,
                )
                txt = await resp.text()
                status = resp.status  # noqa: F841 - Assignment is used to trigger side effects or retain debugging clues
                u, l_, pp = _count_features(txt)
                max_u = max(max_u, u)
                max_l = max(max_l, l_)
                max_p = max(max_p, pp)
                ok += 1
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
                continue
        if ok == 0:
            logger.warning("反检测基线：采样全失败，沿用出厂默认阈值")
            return AntiScanBaseline()
        bl = AntiScanBaseline(
            probed=True,
            uuid_threshold=max(DEF_UUID_TH, _ceil_mul(max_u, factor)),
            min_text=max(DEF_MIN_TEXT, _ceil_mul(max_l, factor)),
            placeholder_threshold=max(DEF_PLACEHOLDER_TH, _ceil_mul(max_p, factor)),
            sample_max_uuid=max_u,
            sample_max_len=max_l,
            sample_max_placeholder=max_p,
            samples=ok,
            fingerprint=f"uuid={max_u}/len={max_l}",
        )
        _baseline = bl
        logger.debug(
            "反检测基线: %s → uuid>%s len>%s ph>%s (%s)",
            bl.fingerprint, bl.uuid_threshold, bl.min_text,
            bl.placeholder_threshold, bl.samples,
        )
        return bl
    finally:
        if close_session:
            # 2026-10-04: The close of a sampling session must be **held by someone**. The primary reason is **previous project examples**:
            # note archived during the English-only comment cleanup; the original Chinese text is kept in the cleanup change log
            # Cancel the next run, here await has the risk of replacing the original exception or swallowing the cancellation ⇒ Only handle the handle, do not change the cancellation semantics.
            _close_task = asyncio.ensure_future(session.close())
            _PENDING_CLOSES.add(_close_task)
            _close_task.add_done_callback(_PENDING_CLOSES.discard)


async def ensure_anti_scan_baseline(
    target: str,
    *,
    session=None,
) -> Optional[AntiScanBaseline]:
    """Learn the target baseline on demand, for consumers that run before recon.

    The recon phase learns the baseline well into a run, but the pre-recon cookie
    bootstrap (scan_runner._try_default_login) already probes login paths. With no
    baseline recorded, AntiScanDetector.is_fake_404 has no page-size peak to exempt
    and flags every >5000B 404 body as a soft-404; a measured demo run emitted 19
    such warnings plus 2 slump alarms before recon had started.

    Sampling reuses the runtime session, same as detect_anti_scan_baseline (see the
    session-mismatch incident referenced there). Idempotent: a probed baseline wins,
    and a failed attempt is latched so a flapping target cannot re-sample on every
    call.
    """
    global _ensure_attempted
    _bl = get_anti_scan_baseline()
    if _bl is not None and getattr(_bl, "probed", False):
        return _bl
    if _ensure_attempted:
        return get_anti_scan_baseline()

    from vulnclaw.config.settings import settings as _settings

    if not _settings.enable_anti_scan_baseline:
        return get_anti_scan_baseline()

    _ensure_attempted = True
    try:
        await detect_anti_scan_baseline(
            target,
            session=session,
            concurrency=2,
            samples=_settings.anti_scan_baseline_samples,
        )
    except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single-point exception must not interrupt the main process
        logger.warning("反检测基线：按需学习失败，沿用出厂默认阈值")
        return get_anti_scan_baseline()
    return get_anti_scan_baseline()



async def _fetch(session, url):
    return await asyncio.wait_for(
        session.get(url, timeout=aiohttp.ClientTimeout(total=15)), timeout=15
    )


def _ceil_mul(v: int, factor: float) -> int:
    return int(math.ceil(v * factor))


_PENDING_CLOSES: set = set()


__all__ = [
    "AntiScanBaseline", "get_anti_scan_baseline", "detect_anti_scan_baseline",
    "ensure_anti_scan_baseline",
]