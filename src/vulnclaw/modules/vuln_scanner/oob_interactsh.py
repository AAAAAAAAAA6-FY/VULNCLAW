# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.


from vulnclaw.core.logger import logger
from typing import Dict, List, Optional

# ============================================================
# ============================================================
async def get_interactsh_domain_async() -> Optional[str]:
    """获取一个 Interactsh 域名（用于带外测试）。

    A1.1 收敛：统一委托 core/oob_channel.OOBChannel（provider=interactsh），
    消除与 oob_channel 的重复实现与行为漂移；申请/轮询走同一后端，回调自动进入
    A1.4 证据链审计。通道不可用返回 None，由调用方决定降级路径。
    """
    try:
        from vulnclaw.core.oob_channel import OOBChannel
        # If the # oast public server is unreachable, fail consecutively 2 times → circuit break for 300s and directly go to dnslog during
        # No longer wait for 8s each time). Hardcoding interactsh will cause the engine to OOB when oast is not accessible,
        domain = await OOBChannel(provider="auto").request_domain()
        if domain:
            logger.info(f"📡 [Interactsh] 获取到域名: {domain}")
        else:
            logger.debug("📡 [Interactsh] 通道不可用，返回 None")
        return domain
    except Exception as e:  # noqa: BLE001
        logger.warning(f"📡 [Interactsh] 获取失败: {e}")
        return None


# ============================================================
# ============================================================
async def get_interactsh_poll(domain: str, timeout: int = 15,
                              target: str = "") -> List[Dict]:
    """轮询 Interactsh 回调（A1.1：委托 OOBChannel，返回原始回调字典）。

    返回每个回调的原始 interactsh JSON 字典，并兼容 net_engines / verify 的
    kebab-case 键（raw-request / q-type），与旧实现形状一致，避免回归。

    P0 熔断：``target`` 传入扫描目标（URL 或 host）。该目标若已被判定外发被封禁，
    直接返回空列表，不再空等 ``timeout`` 秒——这是 attack 阶段被 OOB 拖死的主因之一。
    """
    try:
        from vulnclaw.core.oob_channel import (
            OOBChannel,
            is_oob_blocked,
            record_oob_result,
            target_key_from_url,
        )
        _tgt = target or target_key_from_url(domain or "")
        ch = OOBChannel(provider="auto")
        await ch.request_domain()
        if is_oob_blocked(_tgt):
            items = await ch.poll(timeout=min(6, timeout))
            if not items:
                logger.debug("📡 [Interactsh poll] OOB 熔断生效，跳过轮询")
                return []
        else:
            items = await ch.poll(timeout=timeout)
        record_oob_result(_tgt, bool(items))
        out: List[Dict] = []
        for it in (items or []):
            extra = getattr(it, "extra", None) or {}
            d = dict(extra)
            # Catch both interactsh in raw_request. Otherwise, the engine side may be affected
            d.setdefault(
                "raw-request",
                d.get("raw_request", "") or str(extra.get("data") or ""),
            )
            d.setdefault("q-type", d.get("q-type") or d.get("type") or d.get("protocol") or "")
            d.setdefault("protocol", d.get("protocol", "") or "")
            out.append(d)
        if out:
            logger.info(f"📡 [Interactsh poll] 捕获 {len(out)} 条交互")
        return out
    except Exception as e:  # noqa: BLE001
        logger.debug(f"📡 [Interactsh poll] 异常: {e}")
        return []


__all__ = [
    'get_interactsh_domain_async',
    'get_interactsh_poll',
]
