"""Finding 的 Evidence 执行锚（P0-4，2026-10-25）。

为什么需要
----------
当前 finding 有 evidence / curl_command / response_evidence，但**没有一条锚能回答**：
「这条结论是由**哪一版引擎代码**、在**哪一次请求**上产出的？」
后果：
  1. 引擎改了之后，历史 finding 无法判断是哪版产出的（无法复算）；
  2. 同一 finding 换个人重跑不出同样结果时，无法定位差异在引擎还是在目标；
  3. 报告里的结论无法被第三方**独立重放校验**（REA 的 Evidence 绑定范式）。

设计
----
evidence_ref 是一个**可复算锚**，由四段组成，任一段缺失就如实留空（不编造）：

  engine       引擎名 + 引擎源文件的 sha256 前 16 位（代码锚）
  request      url + param + payload 的归一化指纹（请求锚）
  response     响应 status + 长度 + 正文 sha256 前 16 位（响应锚，有则填）
  observed_at  观测时刻（ISO，供时序比对）

刻意**不做的**：不引入外部依赖、不重发请求、不改 finding 的任何既有字段。
纯计算，零网络，零副作用。
"""

from __future__ import annotations

import hashlib
import os
from typing import Any, Dict, Optional

__all__ = ["build_evidence_ref", "engine_source_sha", "normalize_for_hash"]

#: 引擎名 → 源文件路径 的惰性缓存（避免每条 finding 都去 glob 一次）
_ENGINE_SRC_CACHE: Dict[str, Optional[str]] = {}

#: 引擎源文件所在目录（相对项目根）
_ENGINE_DIRS = ("src/vulnclaw/engines", "src/vulnclaw/modules", "src/vulnclaw/core")


def normalize_for_hash(text: str, limit: int = 4096) -> str:
    """把文本归一化后再哈希：去首尾空白、折叠连续空白、截断。

    截断的是**哈希输入**而不是结论 —— 目的只是让「同一份证据」在不同运行间
    得到同一个指纹（响应里常有随机 token / 时间戳，过长部分对判定无贡献）。
    """
    s = " ".join(str(text or "").split())
    return s[:limit]


def _sha16(text: str) -> str:
    return hashlib.sha256(str(text).encode("utf-8", "replace")).hexdigest()[:16]


def engine_source_sha(engine_name: str) -> str:
    """取引擎源文件的 sha256 前 16 位（代码锚）。

    找不到引擎源文件时返回空串 —— **不编造**。空串在报告里读作「代码锚缺失」，
    这本身是有用信息（说明该引擎名对不上任何源文件）。
    """
    name = str(engine_name or "").strip()
    if not name:
        return ""
    if name in _ENGINE_SRC_CACHE:
        path = _ENGINE_SRC_CACHE[name]
    else:
        path = _locate_engine_source(name)
        _ENGINE_SRC_CACHE[name] = path
    if not path:
        return ""
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()[:16]
    except Exception:  # noqa: BLE001 - 读不到就不给锚
        return ""


def _locate_engine_source(engine_name: str) -> Optional[str]:
    """按引擎名在已知目录里找源文件（同名文件优先，其次 content 里出现该名字）。"""
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    root = os.path.dirname(root)  # -> 项目根
    target = engine_name.lower().replace("-", "_")
    candidates = []
    for rel in _ENGINE_DIRS:
        d = os.path.join(root, rel)
        if not os.path.isdir(d):
            continue
        try:
            for fn in os.listdir(d):
                if not fn.endswith(".py"):
                    continue
                full = os.path.join(d, fn)
                stem = fn[:-3].lower()
                # 优先：文件名包含引擎名（如 xss → web_xss_engines.py）
                if target in stem:
                    return full
                candidates.append(full)
        except Exception:  # noqa: BLE001
            continue
    return None


def build_evidence_ref(finding: Any, observed_at: str = "") -> Dict[str, Any]:
    """构造一条 finding 的 evidence_ref（可复算锚）。

    返回 {"engine": {...}, "request": {...}, "response": {...}, "observed_at": str}。
    任一段缺失时该段为 None（显式缺失，不编造）。
    """
    if not isinstance(finding, dict):
        return {"engine": None, "request": None, "response": None, "observed_at": str(observed_at or "")}

    # —— 引擎锚 ——
    eng = str(finding.get("engine") or finding.get("source") or finding.get("bundle_engine") or "").strip()
    engine_part = None
    if eng:
        engine_part = {
            "name": eng,
            "src_sha16": engine_source_sha(eng),  # 空串 = 源码锚缺失（如实标注）
        }

    # —— 请求锚 ——
    url = str(finding.get("url") or "").strip()
    param = str(finding.get("parameter") or "").strip()
    payload = str(finding.get("payload") or finding.get("evidence") or "").strip()
    request_part = None
    if url or param:
        request_part = {
            "url_sha16": _sha16(url) if url else "",
            "param": param,
            "payload_sha16": _sha16(normalize_for_hash(payload)) if payload else "",
        }

    # —— 响应锚（有则填）——
    resp_text = str(finding.get("response_evidence") or finding.get("evidence") or "").strip()
    response_part = None
    if resp_text:
        response_part = {
            "body_sha16": _sha16(normalize_for_hash(resp_text)),
            "status": finding.get("status"),
            "len": len(resp_text),
        }

    return {
        "engine": engine_part,
        "request": request_part,
        "response": response_part,
        "observed_at": str(observed_at or ""),
    }
