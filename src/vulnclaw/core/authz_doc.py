# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

"""签名授权书（Signed Authorization Document）——把"授权"从**提示词文案**升级为**可验证凭据**。

## 这个模块存在的唯一理由（外部评审缺口 ④）

本仓此前**没有任何**可验证的授权凭据：全仓 grep
`授权书 | signed_authorization | signature_verify | scope_attestation` = **0 命中**。
最接近的东西只是**提示词层声明** —— `ai/core.py:726` 与
`ai/prompt_registry.py:1785` 注入给模型的「已获得目标属主书面授权」，
它是**给模型看的文案**（作用是降低安全对齐模型的拒答率），
**不是可被机器校验的凭据**；`ai/core.py:721-722` 的注释自陈
「这是未来多租户平台的合规刚需」= 当时**未实现**。

    ⚠️ 提示词层声明 ≠ 可验证凭据。
    前者影响的是"模型愿不愿意干"，后者决定的是"平台允不允许干"。
    本模块提供**后者**：一份签名 JSON、一次 HMAC 验签、一个真实的执行点
    （`cli.py` 的 `_authz_scan_gate`，扫描开始前 fail-closed）。
    本模块**不修改**任何提示词（那是产品决策，不在本模块职责内）。

## 文档格式

    {
      "version":    "1",
      "algo":       "hmac-sha256",
      "issuer":     "签发方（授权方 / 客户 / 项目属主）",
      "subject":    "被授权方（执行扫描的主体）",
      "targets":    ["example.com", "*.wild.example", "10.0.0.0/8"],
      "not_before": "2026-10-16T00:00:00Z",
      "not_after":  "2026-11-15T00:00:00Z",
      "nonce":      "一次性随机串（防两份授权书字节相同）",
      "issued_at":  "签发时刻（ISO8601，参与签名）",
      "signature":  "hmac-sha256(规范化(其余字段), AUTHZ_HMAC_KEY)"
    }

## 与既有出证体系的关系（**不造第二套规范化**）

`core/evidence_merkle.py` / `core/audit_receipt.py` / `core/policy_ledger.py`
已经定义了本仓的规范化口径与返回契约，本模块**逐条对齐**：

    · 规范化   `json.dumps(obj, ensure_ascii=False, sort_keys=True, default=str)`
               （三个模块的 `_canon()` 逐字一致，本模块照抄）
    · 摘要     sha256 十六进制（`_sha()`，与三者一致）
    · 返回     `(ok, reason)` 二元组（`verify_ledger` /
               `verify_receipt_chain` / `verify_evidence_chain` 同一形状）
    · 依赖     纯 stdlib（`hmac` + `hashlib` + `json`），**不引入新依赖**

签名算法刻意选 **HMAC-SHA256** 而不是非对称签名：本仓既有的
`audit_receipt.build_receipt_chain(secret=...)` 就是 HMAC，密钥外置（CI secret /
环境变量），与本平台既有的信任模型一致（同一个"持有密钥方可伪造"假设，
不新增信任假设）。

## fail-closed 契约（本模块的硬红线）

一切失败路径都必须返回 `(False, 原因)`：文件缺失 / 读不动 / 非 UTF-8 / JSON 坏 /
顶层不是对象 / 缺必填字段 / `targets` 非数组 / 算法不支持 / 无 `signature` /
**未配置密钥** / 签名不符 / 尚未生效 / 已过期 / 口径不可用（`http_client` 导入失败）。

**绝不"静默放行"** —— 这是本模块与"提示词文案"最本质的区别：
文案缺失时流程照跑（无非少一句免责声明），而凭据缺失时**必须拦住执行**。

## 信任根声明（**别高估本机制**）

- 验签只能证明"**这份文档是用该密钥签的、且没被改过**"，
  它**不证明**签发方真的有权处置 `targets` 里的资产 —— 那是**组织流程**问题
  （谁持有 `AUTHZ_HMAC_KEY`、谁签发），本模块管不了。
- 与 `policy_ledger` 的信任根声明同型：持有密钥 + 写权限的人可以重签一份新的，
  **就地改动**才可检出。二者别混为一谈。

## 目标匹配口径（**与 `http_client.url_in_scope` 同源，不另起一套**）

`authorization_targets()` 的归一化与 `target_in_authorization()` 的判定
**直接委派**给 `core/http_client.py` 的 `_normalize_scope_entry` /
`url_in_scope`（子域命中、`*.example.com` 通配、CIDR、精确 IP、回环豁免），
因此不存在"两套口径漂移"的可能。

**唯一刻意的分歧**：`url_in_scope` 在 scope 为空时返回 `True`（兼容旧行为，
"未配置 = 不限制"）；而授权书的 `targets` 为空时本模块返回 `False`
—— 一份没有目标白名单的授权书不构成任何授权（fail-closed）。
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

#: 文档版本与签名算法标识（都参与签名，改了就验不过）。
DOC_VERSION = "1"
ALGO = "hmac-sha256"

#: HMAC 密钥所在的环境变量名。密钥**不落盘、不进代码**。
KEY_ENV = "AUTHZ_HMAC_KEY"

#: 签名字段名（规范化时被排除，其余字段全部参与签名）。
SIGNATURE_FIELD = "signature"

#: 必填字段（缺任一 ⇒ fail-closed）。
REQUIRED_FIELDS: Tuple[str, ...] = (
    "issuer", "subject", "targets", "not_before", "not_after", "nonce",
)

#: 单份授权书的 targets 上限（防一份巨型文档把 scope 撑爆；超限 fail-closed）。
MAX_TARGETS = 2000


# ------------------------------------------------------------------ 规范化


def _canon(obj: Any) -> str:
    """规范化 —— 与 `evidence_merkle._canon` / `audit_receipt._canon` /
    `policy_ledger._canon` **逐字一致**（本仓唯一口径，别再造第二套）。"""
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, default=str)


def _sha(text: str) -> str:
    """sha256 十六进制摘要 —— 与三个既有出证模块一致。"""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_payload(doc: Dict[str, Any]) -> str:
    """被签名的规范化载荷：**除 `signature` 外的全部顶层字段**。

    用"排除签名"而不是"挑选白名单字段"，是为了让**新增字段自动进入签名覆盖**
    （否则新增一个 `targets_extra` 之类的字段就能绕过签名校验）。
    """
    body = {k: v for k, v in dict(doc or {}).items() if k != SIGNATURE_FIELD}
    return _canon(body)


def compute_signature(doc: Dict[str, Any], key: str) -> str:
    """HMAC-SHA256(规范化载荷) 十六进制 —— 纯函数，同输入必同输出。"""
    return hmac.new(
        str(key).encode("utf-8"),
        canonical_payload(doc).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def sign_document(doc: Dict[str, Any], key: str) -> Dict[str, Any]:
    """返回**带 signature 的新文档**（不改动入参，便于测试与调用方持有原值）。"""
    out = dict(doc or {})
    out[SIGNATURE_FIELD] = compute_signature(out, key)
    return out


def key_from_env(name: str = KEY_ENV) -> str:
    """从环境变量读 HMAC 密钥；未配置返回空串（调用方必须 fail-closed）。"""
    return str(os.environ.get(str(name or KEY_ENV), "") or "").strip()


# ------------------------------------------------------------------ 时间


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    """统一成 `YYYY-MM-DDTHH:MM:SSZ`（UTC，秒级，无微秒 ⇒ 可读可比较）。"""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(text: Any) -> Optional[datetime]:
    """解析 ISO8601；容忍尾部 `Z`、容忍无时区（按 UTC 解释）；失败返回 None。"""
    s = str(text or "").strip()
    if not s:
        return None
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def check_validity(doc: Any, now: Optional[datetime] = None) -> Tuple[bool, str]:
    """有效期检查（`not_before` / `not_after`）。坏时间戳一律 fail-closed。"""
    if not isinstance(doc, dict):
        return False, "授权书不是 JSON 对象"
    nb = _parse_iso(doc.get("not_before"))
    na = _parse_iso(doc.get("not_after"))
    if nb is None:
        return False, "授权书缺少可解析的 not_before（ISO8601）"
    if na is None:
        return False, "授权书缺少可解析的 not_after（ISO8601）"
    cur = now or _utcnow()
    if cur.tzinfo is None:
        cur = cur.replace(tzinfo=timezone.utc)
    cur = cur.astimezone(timezone.utc)
    if cur < nb:
        return False, f"授权书尚未生效（not_before={_iso(nb)} > now={_iso(cur)}）"
    if cur > na:
        return False, f"授权书已过期（not_after={_iso(na)} < now={_iso(cur)}）"
    return True, "ok"


# ------------------------------------------------------------------ 加载 / 验签


def load_document(path: Any) -> Tuple[Optional[Dict[str, Any]], str]:
    """读盘并解析授权书。返回 `(doc 或 None, 原因)` —— 任何失败都不抛异常。"""
    p = str(path or "").strip()
    if not p:
        return None, "未提供授权书路径（AUTHZ_DOC_FILE / --file）"
    try:
        from pathlib import Path

        f = Path(p)
        if not f.is_file():
            return None, f"授权书文件不存在: {p}"
        text = f.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return None, f"授权书不是 UTF-8 编码: {p}"
    except OSError as exc:
        return None, f"授权书读取失败: {exc}"
    except Exception as exc:  # noqa: BLE001 - 加载失败必须给出 (None, 原因)，绝不抛
        return None, f"授权书读取异常: {exc}"
    try:
        doc = json.loads(text)
    except ValueError as exc:
        return None, f"授权书 JSON 解析失败: {exc}"
    if not isinstance(doc, dict):
        return None, "授权书顶层必须是 JSON 对象"
    return doc, "ok"


def verify_document(
    doc: Any,
    key: Optional[str] = None,
    key_env: str = KEY_ENV,
    now: Optional[datetime] = None,
) -> Tuple[bool, str]:
    """结构 → 签名 → 有效期，逐道 fail-closed。返回 `(ok, reason)`。

    `key=None` 时从环境变量 `key_env` 读；**读不到即失败**（不静默放行）。
    """
    if not isinstance(doc, dict):
        return False, "授权书不是 JSON 对象"
    missing = [f for f in REQUIRED_FIELDS if doc.get(f) in (None, "", [], {})]
    if missing:
        return False, "授权书缺少必填字段: " + ", ".join(missing)
    targets = doc.get("targets")
    if not isinstance(targets, list):
        return False, "授权书 targets 必须是数组（域名 / CIDR 列表）"
    if len(targets) > MAX_TARGETS:
        return False, f"授权书 targets 过多（{len(targets)} > {MAX_TARGETS}）"
    algo = str(doc.get("algo") or ALGO).strip().lower()
    if algo != ALGO:
        return False, f"不支持的签名算法: {algo}（仅支持 {ALGO}）"
    sig = str(doc.get(SIGNATURE_FIELD) or "").strip()
    if not sig:
        return False, "授权书缺少 signature 字段（未签名）"
    real_key = key if key is not None else key_from_env(key_env)
    if not real_key:
        return False, f"未配置 HMAC 密钥（环境变量 {key_env}），无法验签（fail-closed）"
    expect = compute_signature(doc, real_key)
    if not hmac.compare_digest(expect, sig):
        return False, "签名不符（授权书内容被改动，或密钥不符）"
    return check_validity(doc, now=now)


def load_and_verify(
    path: Any,
    key: Optional[str] = None,
    key_env: str = KEY_ENV,
    now: Optional[datetime] = None,
) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    """`load_document` + `verify_document` 的组合入口。返回 `(ok, 原因, doc)`。"""
    doc, why = load_document(path)
    if doc is None:
        return False, why, None
    ok, reason = verify_document(doc, key=key, key_env=key_env, now=now)
    return ok, reason, doc


# ------------------------------------------------------------------ 摘要 / 目标匹配


def summary(doc: Any) -> Dict[str, Any]:
    """给 CLI / 日志用的可读摘要（**不含 signature**）。"""
    d = doc if isinstance(doc, dict) else {}
    targets = d.get("targets")
    return {
        "version": str(d.get("version") or ""),
        "algo": str(d.get("algo") or ""),
        "issuer": str(d.get("issuer") or ""),
        "subject": str(d.get("subject") or ""),
        "targets": [str(t) for t in targets] if isinstance(targets, list) else [],
        "not_before": str(d.get("not_before") or ""),
        "not_after": str(d.get("not_after") or ""),
        "nonce": str(d.get("nonce") or ""),
        "issued_at": str(d.get("issued_at") or ""),
    }


def _scope_helpers():
    """惰性取 `http_client` 的 scope 口径。

    返回 `(normalize, matcher)`；口径不可用（导入失败）时返回 `(None, None)`，
    调用方必须 **fail-closed**。刻意**委派**而不是复制一份实现：
    复制 = 迟早漂移成"两套口径"（本仓反复打击的失效模式）。
    """
    try:
        from vulnclaw.core.http_client import _normalize_scope_entry, url_in_scope

        return _normalize_scope_entry, url_in_scope
    except Exception:  # noqa: BLE001 - 口径不可用 ⇒ 由调用方 fail-closed
        return None, None


def authorization_targets(doc: Any) -> List[str]:
    """授权书 `targets` 归一化后的白名单条目（与 `http_client.parse_scope` 同口径）。

    归一化委派给 `_normalize_scope_entry`：`https://WWW.X.com/` /
    `.x.com` / `*.x.com` 统一成小写 host；CIDR 与精确 IP 原样保留；
    空条目丢弃。`targets` 不是数组（或口径不可用）⇒ 返回空列表（调用方必须
    fail-closed）。
    """
    normalize, _matcher = _scope_helpers()
    if normalize is None:
        return []
    raw = (doc or {}).get("targets") if isinstance(doc, dict) else None
    if not isinstance(raw, list):
        return []
    out: List[str] = []
    for entry in raw:
        norm = normalize(entry)
        if norm:
            out.append(norm)
    return out


def target_in_authorization(
    url_or_host: Any,
    doc: Any = None,
    entries: Optional[List[str]] = None,
) -> bool:
    """目标是否落在授权书白名单内（**与 `url_in_scope` 行为逐项一致**）。

    委派给 `http_client.url_in_scope`：子域命中自身与所有子域、
    `*.example.com` 与 `example.com` 等价、CIDR 支持、回环地址豁免
    （`127.0.0.0/8` / `::1` / `localhost`）—— 平台口径如此，
    授权书沿用同一口径，不另立一套。

    **fail-closed 的两处**（与 `url_in_scope` 的唯一分歧，见模块 docstring）：
      · `entries` 为空 ⇒ False（一份没有目标白名单的授权书不构成授权；
        `url_in_scope` 对空 scope 返回 True 是"未配置 = 不限制"的旧行为兼容）；
      · scope 口径不可用（导入失败）⇒ False。
    """
    if entries is None:
        entries = authorization_targets(doc or {})
    entries = [str(e) for e in (entries or []) if str(e or "").strip()]
    if not entries:
        return False
    _normalize, matcher = _scope_helpers()
    if matcher is None:
        return False
    target = str(url_or_host or "").strip()
    if not target:
        return False
    # 裸 host / 裸 IP 必须补协议：url_in_scope 用 urlparse().hostname 取 host，
    # 对 "sub.example.com"（无协议）会得到 hostname=None ⇒ 直接返回 True（fail-open！）。
    # 授权书调用方完全可能传裸域，故此处先补齐再委派。
    if "://" not in target:
        target = "http://" + target
    try:
        return bool(matcher(target, entries))
    except Exception:  # noqa: BLE001 - 判定异常一律视为"不在授权范围"
        return False


def targets_cover(doc: Any, urls: Any) -> Tuple[bool, List[str]]:
    """批量判定：返回 `(是否全部命中, 未命中的条目)`。空输入 ⇒ `(False, [])`。"""
    items = [str(u) for u in (urls or []) if str(u or "").strip()]
    if not items:
        return False, []
    entries = authorization_targets(doc)
    misses = [u for u in items if not target_in_authorization(u, entries=entries)]
    return (not misses), misses


# ------------------------------------------------------------------ 自签（运维/测试）


def build_document(
    issuer: str,
    subject: str,
    targets: Any,
    days: int = 30,
    not_before: Any = "",
) -> Dict[str, Any]:
    """构造一份**未签名**的授权书（`sign_document` 补 signature）。

    `targets` 接受逗号串或字符串列表（原始条目即可，验签后由
    `authorization_targets` 归一化）。`days` 不足 1 天按 1 天算
    （一份 0 天有效期的授权书没有任何用途，且几乎必然立刻"已过期"）。
    """
    if isinstance(targets, str):
        raw = [t.strip() for t in targets.split(",")]
    else:
        raw = [str(t).strip() for t in (targets or [])]
    raw = [t for t in raw if t]
    nb = _parse_iso(not_before) or _utcnow()
    span = max(1, int(days or 0))
    now = _utcnow()
    return {
        "version": DOC_VERSION,
        "algo": ALGO,
        "issuer": str(issuer or "").strip(),
        "subject": str(subject or "").strip(),
        "targets": raw,
        "not_before": _iso(nb),
        "not_after": _iso(nb + timedelta(days=span)),
        "nonce": secrets.token_hex(16),
        "issued_at": _iso(now),
    }
