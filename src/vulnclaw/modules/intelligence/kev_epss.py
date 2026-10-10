# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# modules/intelligence/kev_epss.py
"""P0: CISA KEV + FIRST EPSS 情报拉取与查询（漏洞"可利用性"优先级）。

数据源
------
- KEV（已知被利用漏洞目录）:
  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  顶层 ``{"vulnerabilities": [{"cveID": "CVE-...", ...}, ...]}``。实测响应带
  ``Content-Encoding: gzip`` ⇒ aiohttp 自动解压，``async_get`` 拿到的是**明文 JSON**。
- EPSS（利用预测评分，批量）:
  https://epss.empiricalsecurity.com/epss_scores-current.csv.gz
  （旧域名 https://epss.cyentia.com/... 实测 **301** 到新域名，见 ``EPSS_URL`` 处注释）
  ⚠️ 实测该响应**没有** ``Content-Encoding``（``Content-Type: binary/octet-stream``，
  ``Content-Length: 2705070``）⇒ aiohttp 不自动解压，``async_get`` 返回的是
  "gzip 字节被 utf-8/errors=ignore 解码后"的**已损坏文本**（2,705,070 字节 → 1,433,022
  字符，高位字节被丢弃，事后无法 re-gzip）。因此本模块：① 先走 ``async_get`` 文本通道；
  ② 一旦识别出该形态，改走**项目自有的 httpx 会话**（``core.http_client.get_http2_manager``，
  同样挂 allowed_scope 事件钩子）取**原始字节**再 ``gzip.decompress``。两条通道都是项目既有
  出口（无 subprocess），任一条失败都只降级、绝不抛。

CSV 格式坑（2026-10-10 真下载解压实测，384,995 行）
---------------------------------------------------
    第 0 行: #model_version:v2026.06.15,score_date:2026-10-09T12:00:22Z   ← 注释（逗号后无空格）
    第 1 行: cve,epss,percentile                                           ← 真表头
    第 2 行: CVE-1999-0001,0.03351,0.88366
所有以 ``#`` 开头的行必须先剔除（实测恰好 1 行，但**不写死行数**），否则
``csv.DictReader`` 会把注释行当表头 ⇒ 全表解析出 **0 条**（"看着有数据其实一条没读到"）。

降级与缓存
----------
- 网络不可达 / 非 200 / 解析失败 ⇒ 返回 ``{}`` + 一条明确的 ``SKIPPED`` 日志，不抛异常；
  ⚠️ ``async_get`` 在 ``settings.allowed_scope`` 非空时会**抛** ``ScopeGuardError``（异常，
  不是返回空）⇒ 必须 catch-all 兜住。
- 缓存落 ``_runtime_cache/intel/``（**子目录**：``_runtime_cache`` 根目录的散落文件会被
  归档脚本收走并删除源文件）；第二次调用命中缓存不再下载。
- ⚠️ EPSS **冷启动会取两次**（设计取舍：``async_get`` 是项目统一出口，必须优先走）：
  文本通道一次（aiohttp 拿到损坏 gzip，必被丢弃，实测 ~13s）+ 原始字节通道一次（~2s，得数）；
  落盘后第二轮无任何请求（实测 ~4s，纯解析 38 万行）。
- ``lookup()`` 是**同步**查询，只读进程内已加载索引（需先 ``await fetch_kev/fetch_epss``），
  无数据时给默认 ``False`` / ``0.0``，不抛异常、不发请求。
"""

import csv
import gzip
import json
import os
import zlib
from typing import Dict, List, Optional

from vulnclaw.config import PROJECT_CACHE_DIR
from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings

# 情报源（KEV / EPSS）
KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
# ⚠️ 2026-10-10 实测：旧域名 epss.cyentia.com 已 **301** 到下方新域名（S3 + CloudFront，
# ``Location: https://epss.empiricalsecurity.com/epss_scores-current.csv.gz``）。
# aiohttp 会自动跟随重定向，但 httpx 通道（``_download_bytes``）的 allowed_scope 事件钩子
# **对重定向落点同样生效** ⇒ 走旧域名时字节通道必抛 ScopeGuardError（实测），EPSS 永远静默降级。
# 故主用新域名（同时只需在 ALLOWED_SCOPE 里放行这一个 host），旧域名仅作记录。
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
EPSS_URL_LEGACY = "https://epss.cyentia.com/epss_scores-current.csv.gz"
# 备用单查（本模块暂不主动调用，留作人工/后续按需单点校验的口径）
EPSS_API_URL = "https://api.first.org/data/v1/epss?cve={cve}"

# 缓存子目录（必须是子目录，见模块 docstring）
CACHE_SUBDIR = "intel"
# 缓存文件名（KEV 存明文 JSON；EPSS 统一存 gzip，体积约 2.7MB）
KEV_CACHE_NAME = "known_exploited_vulnerabilities.json"
EPSS_CACHE_NAME = "epss_scores-current.csv.gz"

# gzip 魔数（判定 async_get 的文本通道是否把二进制解坏了）
_GZIP_MAGIC = b"\x1f\x8b"
# EPSS 原始字节上限（实测 2.7MB；上限只作"压缩炸弹/异常响应"兜底）
_MAX_EPSS_BYTES = 32 * 1024 * 1024

# 进程内索引（None = 尚未加载；{} = 已尝试但无数据/失败）
_KEV_MEMO: Optional[Dict[str, dict]] = None
_EPSS_MEMO: Optional[Dict[str, dict]] = None


# ============================================================
# 缓存路径（测试可 monkeypatch 本模块的 PROJECT_CACHE_DIR）
# ============================================================
def _intel_dir() -> str:
    """情报缓存目录：``<PROJECT_CACHE_DIR>/intel``（**子目录**，避免被归档脚本收走）。"""
    return os.path.join(PROJECT_CACHE_DIR, CACHE_SUBDIR)


def _cache_path(name: str) -> str:
    """缓存文件绝对/相对路径（PROJECT_CACHE_DIR 为绝对路径 ⇒ 结果亦为绝对路径）。"""
    return os.path.join(_intel_dir(), name)


def _write_bytes_file(path: str, blob: bytes) -> bool:
    """原子性够用的落盘（创建父目录）；失败只记日志，返回 False，绝不抛。"""
    try:
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(blob)
        return True
    except OSError as exc:
        logger.warning(f"🌐 [KEV/EPSS] 缓存写入失败 {path}: {exc}")
        return False


def _read_text_file(path: str) -> Optional[str]:
    """读文本缓存；不存在/不可读返回 None（debug 级，不刷屏、不算 SKIPPED）。"""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read()
    except OSError as exc:
        logger.debug(f"🌐 [KEV/EPSS] 未命中缓存 {path}: {exc}")
        return None


def _decompress_text(blob: bytes) -> Optional[str]:
    """gzip 魔数 ⇒ 先解压；否则当明文。解压/解码失败返回 None（不抛）。"""
    if blob[:2] == _GZIP_MAGIC:
        try:
            blob = gzip.decompress(blob)
        except (OSError, EOFError, zlib.error) as exc:
            logger.warning(f"🌐 [KEV/EPSS] SKIPPED: gzip 解压失败: {exc}")
            return None
    try:
        return blob.decode("utf-8")
    except UnicodeDecodeError:
        # 非 UTF-8 文本（理论上不会走到）：保留可读部分而不是整段丢弃
        return blob.decode("utf-8", errors="replace")


def _read_gzip_text(path: str) -> Optional[str]:
    """读 gzip 文本缓存；不存在/损坏返回 None。"""
    try:
        with open(path, "rb") as fh:
            blob = fh.read()
    except OSError as exc:
        logger.debug(f"🌐 [KEV/EPSS] 未命中缓存 {path}: {exc}")
        return None
    if not blob:
        return None
    return _decompress_text(blob)


# ============================================================
# 解析（纯函数，便于单测直接喂样例）
# ============================================================
def _norm_cve(value: object) -> str:
    """CVE 号归一化：去空白 + 大写（索引键统一形态）。"""
    return str(value or "").strip().upper()


def _data_lines(text: str) -> List[str]:
    """剔除**所有**以 ``#`` 开头的注释行与空行，返回 CSV 数据行。

    实测恰好 1 行注释，但这里刻意不写死行数（注释行可能增加，如多源/多段模型版本）。
    """
    lines: List[str] = []
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        lines.append(line)
    return lines


def _looks_like_csv(text: str) -> bool:
    """首个非注释行是否为 ``cve,...`` 表头（用于识别"文本通道已被二进制损坏"）。"""
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        return line.lower().startswith("cve,")
    return False


def _parse_kev_json(text: str) -> Dict[str, dict]:
    """KEV JSON → ``{CVE 号: KEV 条目}``；结构不符/无有效条目返回 ``{}``（不抛）。"""
    try:
        raw = json.loads(text)
    except (json.JSONDecodeError, TypeError, ValueError):
        return {}
    if not isinstance(raw, dict):
        return {}
    entries = raw.get("vulnerabilities")
    if not isinstance(entries, list):
        return {}
    index: Dict[str, dict] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        key = _norm_cve(entry.get("cveID"))
        if not key.startswith("CVE-"):
            continue
        index[key] = entry
    return index


def _parse_epss_csv(text: str) -> Dict[str, dict]:
    """EPSS CSV → ``{CVE 号: {"epss": float, "percentile": float}}``。

    ⚠️ 表头前可能有 ``#`` 注释行 —— 必须先 ``_data_lines`` 剔除再喂 ``csv.DictReader``，
    否则注释行会被当成表头 ⇒ 全表解析出 0 条。
    """
    rows = _data_lines(text)
    if not rows:
        return {}
    reader = csv.DictReader(rows)
    fields = [str(f or "").strip().lower() for f in (reader.fieldnames or [])]
    if "cve" not in fields or "epss" not in fields:
        logger.warning(f"🌐 [EPSS] SKIPPED: CSV 表头异常 {reader.fieldnames}")
        return {}
    index: Dict[str, dict] = {}
    for row in reader:
        key = _norm_cve(row.get("cve"))
        if not key.startswith("CVE-"):
            continue
        try:
            epss = float(str(row.get("epss") or "").strip())
            percentile = float(str(row.get("percentile") or "0").strip() or 0.0)
        except (TypeError, ValueError):
            continue  # 单行脏数据跳过，不影响其余条目
        index[key] = {"epss": epss, "percentile": percentile}
    return index


# ============================================================
# 下载（两条项目既有出口，均 catch-all）
# ============================================================
async def _download_text(url: str) -> Optional[str]:
    """项目统一出口 ``async_get`` 包装。

    ⚠️ ``async_get`` 在 ``settings.allowed_scope`` 非空且 URL 越界时会**抛**
    ``ScopeGuardError``（异常而非返回空）⇒ 这里 catch-all 兜住，任何失败都只返回 None。
    （延迟 import：既避免 import 期建会话，也让测试可 monkeypatch
    ``vulnclaw.core.utils.async_get``。）
    """
    from vulnclaw.core.utils import async_get  # 延迟 import：见 docstring

    try:
        status, text, _ = await async_get(
            url, timeout=settings.intel_timeout, no_retry=True
        )
    except Exception as exc:  # noqa: BLE001 - T15: 含 ScopeGuardError/网络异常，一律降级
        logger.warning(f"🌐 [KEV/EPSS] SKIPPED: 请求异常 {url}: {exc}")
        return None
    if status != 200:
        # status=0 时 text 是**具体原因**（熔断 / 去重 / 预算 / egress 拦截 / 网络异常），
        # 不带原因的话日志只有 "HTTP 0"，排查时等于没说（实测踩到）。
        reason = (text or "").strip().replace("\n", " ")[:200]
        logger.warning(f"🌐 [KEV/EPSS] SKIPPED: {url} 返回 HTTP {status} {reason}")
        return None
    if not text:
        logger.warning(f"🌐 [KEV/EPSS] SKIPPED: {url} 响应为空")
        return None
    return text


async def _download_bytes(url: str) -> Optional[bytes]:
    """原始字节通道：复用**项目自有 httpx 会话**（挂 allowed_scope 事件钩子）。

    仅在 ``async_get`` 的文本通道承载不了二进制时启用（见模块 docstring 的 EPSS 说明）。
    出站治理口径与 ``core.http_client._http2_request`` 对齐：先 ``check_egress`` 再
    ``check_ssrf``（各自未启用时零开销），再发请求。
    任何失败（含 ScopeGuardError / httpx 缺失）都只记 warning 并返回 None，绝不抛。
    """
    try:
        from vulnclaw.core.http_client import (
            check_egress,
            check_ssrf,
            get_http2_manager,
            http2_enabled,
        )

        if not http2_enabled():
            logger.warning("🌐 [KEV/EPSS] httpx 通道不可用，无法取 EPSS 原始字节（将由调用方统一记 SKIPPED）")
            return None
        check_egress(url)  # 出站白名单（EGRESS_ALLOWLIST 非空才启用）
        check_ssrf(url)    # 平台级 SSRF/DNS-rebinding（SSRF_GUARD=1 才启用）
        client = await get_http2_manager().get_client(url)
        # ⚠️ 必须显式 follow_redirects：实测 epss.cyentia.com 返回 **301**，而 httpx.AsyncClient
        # 的默认是"不跟随"（``_http2_request`` 里靠 allow_redirects 参数映射，这里直连 client
        # 就必须自己传）—— 漏了就是 301 + 空 body ⇒ EPSS 永远静默降级（实测踩到）。
        resp = await client.get(
            url, follow_redirects=True, headers={"Accept-Encoding": "identity"}
        )
        if resp.status_code != 200:
            logger.warning(f"🌐 [KEV/EPSS] {url} 原始字节通道返回 HTTP {resp.status_code}")
            return None
        body = resp.content or b""
    except Exception as exc:  # noqa: BLE001 - T15: 含 ScopeGuardError，一律降级
        logger.warning(f"🌐 [KEV/EPSS] 原始字节通道异常 {url}: {exc}")
        return None
    if not body:
        logger.warning(f"🌐 [KEV/EPSS] {url} 原始字节为空")
        return None
    if len(body) > _MAX_EPSS_BYTES:
        logger.warning(
            f"🌐 [KEV/EPSS] {url} 响应 {len(body)} 字节超过上限 {_MAX_EPSS_BYTES}，已截断"
        )
        return body[:_MAX_EPSS_BYTES]
    return body


async def _fetch_epss_text() -> Optional[str]:
    """取 EPSS CSV 文本：先文本通道，识别出"被损坏的 gzip 文本"后转原始字节通道。"""
    text = await _download_text(EPSS_URL)
    if text is None:
        return None
    if _looks_like_csv(text):
        return text
    # 文本通道把 gzip 二进制解坏了（实测常态）⇒ 换原始字节通道
    logger.debug("🌐 [EPSS] 文本通道非 CSV（疑似 gzip 被解码损坏），改走原始字节通道")
    blob = await _download_bytes(EPSS_URL)
    if blob is None:
        # 单点收口：字节通道自身只打细节 warning，这里给出**唯一一条**决定性 SKIPPED
        logger.warning("🌐 [KEV/EPSS] SKIPPED: EPSS 原始字节通道取数失败，本次跳过")
        return None
    return _decompress_text(blob)


# ============================================================
# 对外 API
# ============================================================
async def fetch_kev(force: bool = False) -> Dict[str, dict]:
    """拉取（或读缓存）CISA KEV 目录，返回 ``{CVE 号: KEV 条目}``。

    顺序：进程内索引 → 磁盘缓存（``intel/known_exploited_vulnerabilities.json``）→ 网络。
    网络不可达 / 非 200 / 解析失败 ⇒ 返回 ``{}`` 并记 ``SKIPPED``，**不抛异常**；
    失败结果在本进程内 memo（避免每次 lookup 都重试打网）。
    第二次调用（含换进程）命中磁盘缓存时**不再下载**。

    Args:
        force: True 时忽略进程内索引与磁盘缓存，强制重新下载。

    Returns:
        CVE 号（大写）→ KEV 条目 dict；无数据时 ``{}``。
    """
    global _KEV_MEMO
    if _KEV_MEMO is not None and not force:
        return _KEV_MEMO

    path = _cache_path(KEV_CACHE_NAME)
    if not force:
        cached = _read_text_file(path)
        if cached:
            index = _parse_kev_json(cached)
            if index:
                _KEV_MEMO = index
                logger.debug(f"🌐 [KEV] 命中缓存 {path}: {len(index)} 条")
                return index
            logger.warning(f"🌐 [KEV] 缓存不可解析，重新拉取: {path}")

    text = await _download_text(KEV_URL)
    if text is None:
        _KEV_MEMO = {}
        return {}
    index = _parse_kev_json(text)
    if not index:
        logger.warning("🌐 [KEV] SKIPPED: 解析失败（有效条目 0 条）")
        _KEV_MEMO = {}
        return {}
    _write_bytes_file(path, text.encode("utf-8"))
    _KEV_MEMO = index
    logger.info(f"🌐 [KEV] 已加载 {len(index)} 条已知被利用漏洞（缓存 {path}）")
    return index


async def fetch_epss(force: bool = False) -> Dict[str, dict]:
    """拉取（或读缓存）FIRST EPSS 批量评分，返回 ``{CVE 号: {"epss", "percentile"}}``。

    顺序：进程内索引 → 磁盘缓存（``intel/epss_scores-current.csv.gz``）→ 网络（文本通道，
    必要时转原始字节通道 + ``gzip``）。不可达 / 非 200 / 解析失败 ⇒ ``{}`` + ``SKIPPED``，
    **不抛异常**；第二次调用命中磁盘缓存时**不再下载**。

    Args:
        force: True 时忽略进程内索引与磁盘缓存，强制重新下载。

    Returns:
        CVE 号（大写）→ ``{"epss": float, "percentile": float}``；无数据时 ``{}``。
        注意：全量约 38 万条，索引常驻内存需数十 MB，按需调用即可。
    """
    global _EPSS_MEMO
    if _EPSS_MEMO is not None and not force:
        return _EPSS_MEMO

    path = _cache_path(EPSS_CACHE_NAME)
    if not force:
        cached = _read_gzip_text(path)
        if cached:
            index = _parse_epss_csv(cached)
            if index:
                _EPSS_MEMO = index
                logger.debug(f"🌐 [EPSS] 命中缓存 {path}: {len(index)} 条")
                return index
            logger.warning(f"🌐 [EPSS] 缓存不可解析，重新拉取: {path}")

    text = await _fetch_epss_text()
    if text is None:
        _EPSS_MEMO = {}
        return {}
    index = _parse_epss_csv(text)
    if not index:
        logger.warning("🌐 [EPSS] SKIPPED: 解析失败（有效条目 0 条）")
        _EPSS_MEMO = {}
        return {}
    _write_bytes_file(path, gzip.compress(text.encode("utf-8")))
    _EPSS_MEMO = index
    logger.info(f"🌐 [EPSS] 已加载 {len(index)} 条利用预测评分（缓存 {path}）")
    return index


def lookup(cve: str) -> dict:
    """同步查询某个 CVE 的"可利用性"信号（**只读进程内已加载索引，不发请求、不抛**）。

    需先 ``await fetch_kev()`` / ``await fetch_epss()`` 把索引加载进本进程。

    Args:
        cve: CVE 号（大小写不敏感，如 ``cve-2021-44228``）。

    Returns:
        ``{"kev_known_exploited": bool, "epss_score": float}``；
        未知 CVE / 未加载 / 字段缺失一律给默认 ``False`` / ``0.0``。
    """
    result = {"kev_known_exploited": False, "epss_score": 0.0}
    key = _norm_cve(cve)
    if not key:
        return result
    if key in (_KEV_MEMO or {}):
        result["kev_known_exploited"] = True
    row = (_EPSS_MEMO or {}).get(key)
    if isinstance(row, dict):
        try:
            result["epss_score"] = float(row.get("epss") or 0.0)
        except (TypeError, ValueError):
            result["epss_score"] = 0.0
    return result


def reset_state() -> None:
    """清空进程内索引（**不删磁盘缓存**）：长驻进程显式刷新或测试隔离用。"""
    global _KEV_MEMO, _EPSS_MEMO
    _KEV_MEMO = None
    _EPSS_MEMO = None


__all__ = [
    "KEV_URL",
    "EPSS_URL",
    "EPSS_URL_LEGACY",
    "EPSS_API_URL",
    "fetch_kev",
    "fetch_epss",
    "lookup",
    "reset_state",
]
