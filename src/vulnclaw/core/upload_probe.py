# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/upload_probe.py
"""上传执行探针 —— 真实上传一个无害计算探针，证明「产物被服务端执行」。

存在理由（2026-10-28）
--------------------
`chain_proof.assess_upload_artifact` 的第 1/2 层判据要求「上传回执绑定」
与「上传后生成的挑战被算出」，但**之前没有任何组件能产出这两样东西** ——
`file_upload` 引擎只做「端点发现」（找 multipart 表单），从不真实上传。
⇒ 上传链的第 1/2 层判据在本路径下不可达（如实记为 inconclusive）。

本模块补上该能力：真实发一次 multipart 上传，拿回执，再验证。

三条铁律
--------
1. **主动动作，必须显式放行**：真实上传是"写入目标"的动作，默认拒绝。
   调用方必须过 `danger_guard.require_approval("upload_probe", ...)`；
   合规模式下由 danger_guard 的硬上限拒绝（本模块不自行判断合规）。
2. **挑战必须在上传后确定**：预埋固定输出会被"原样回显"骗过；
   探针内容在**上传前**构造，但答案只有在取回时才知道对不对 ——
   且挑战值来自调用方（每次不同），本模块不生成也不缓存它。
3. **拿不到就说不确定**：解析不回产物 URL / 取回内容不匹配 /
   目标不是解释器 ⇒ 一律 `inconclusive`，**绝不**猜测成功。

明确不做
--------
- 不生成语言特化 payload（.php/.jsp/.py 由调用方按目标指纹选）——
  猜错语言会让探针必然失败，且会让"没执行"被误读成"不存在漏洞"。
- 不做 WAF 绕过/编码变形（那是另一个问题，不该混进判据层）。
- 不写任何文件到目标（探针内容由调用方给出，本模块只发送）。
"""
from __future__ import annotations

import re
from typing import Any, Dict, Optional

from vulnclaw.core.logger import logger

__all__ = [
    "PROBE_DEFAULT_FIELD",
    "build_multipart",
    "run_upload_probe",
]

#: 最常见的 multipart 字段名（绝大多数上传表单用 file / upload / image）。
PROBE_DEFAULT_FIELD = "file"


def build_multipart(filename: str, content: str,
                    field_name: str = PROBE_DEFAULT_FIELD) -> Dict[str, Any]:
    """构造 aiohttp 可用的 multipart 表单数据。

    用 `aiohttp.FormData` 而不是手拼 boundary：手拼容易在非 ASCII /
    特殊字符上出错，且 Content-Length 与 boundary 不一致会让目标直接 400
    （那会被误读成"上传端点不存在"）。
    """
    from aiohttp import FormData

    fd = FormData()
    fd.add_field(field_name, str(content or ""),
                 filename=str(filename or "probe.txt"),
                 content_type="application/octet-stream")
    return fd


async def run_upload_probe(
    upload_url: str,
    *,
    probe_content: str,
    probe_filename: str = "probe.txt",
    field_name: str = PROBE_DEFAULT_FIELD,
    session: Any = None,
    timeout: int = 15,
    artifact_url: Optional[str] = None,
) -> Dict[str, Any]:
    """真实上传探针并尝试取回，返回**观测**（不是结论）。

    返回::

        {"uploaded": bool, "upload_status": int, "artifact_url": str,
         "fetched": bool, "fetch_status": int, "fetch_body": str,
         "fetch_content_type": str, "reason": str}

    调用方把这个观测交给 `chain_proof.assess_upload_artifact` 判定 ——
    **本模块不产 verdict**（判据与执行分离，避免既当运动员又当裁判）。
    """
    out: Dict[str, Any] = {
        "uploaded": False, "upload_status": 0, "artifact_url": "",
        "fetched": False, "fetch_status": 0, "fetch_body": "",
        "fetch_content_type": "", "reason": "",
    }
    if not upload_url:
        out["reason"] = "未提供上传端点"
        return out
    try:
        from vulnclaw.core.utils import async_get, async_post
    except Exception as exc:  # noqa: BLE001 - HTTP 层不可用则不假装上传过
        out["reason"] = f"HTTP 层不可用: {exc}"
        return out

    # ---- ① 真实上传 ----
    try:
        form = build_multipart(probe_filename, probe_content, field_name)
        status, text, _hdr = await async_post(
            upload_url, data=form, session=session, timeout=timeout,
            no_retry=True)
    except Exception as exc:  # noqa: BLE001
        out["reason"] = f"上传请求失败: {exc}"[:200]
        return out
    out["upload_status"] = int(status or 0)
    if not status:
        out["reason"] = "上传未取得响应"
        return out
    out["uploaded"] = True

    # ---- ② 定位产物 ----
    from vulnclaw.core.chain_proof import extract_artifact_url

    url = str(artifact_url or "") or extract_artifact_url(
        text, base_url=upload_url)
    if not url:
        out["reason"] = "上传成功但响应里没有可用的产物 URL（无法绑定回执）"
        return out
    out["artifact_url"] = url

    # ---- ③ 取回 ----
    try:
        f_status, f_text, f_hdr = await async_get(
            url, session=session, timeout=timeout, no_retry=True)
    except Exception as exc:  # noqa: BLE001
        out["reason"] = f"取回产物失败: {exc}"[:200]
        return out
    if not f_status:
        out["reason"] = "取回产物未取得响应"
        return out
    headers = f_hdr if isinstance(f_hdr, dict) else {}
    out["fetched"] = True
    out["fetch_status"] = int(f_status)
    out["fetch_body"] = str(f_text or "")
    out["fetch_content_type"] = str(headers.get("content-type") or "")
    out["reason"] = "已取得上传与取回观测（结论由判据层给出）"
    logger.debug("[UploadProbe] %s -> 产物 %s (status=%s)",
                 upload_url, url, f_status)
    return out
