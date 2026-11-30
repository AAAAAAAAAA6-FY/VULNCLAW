# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# core/chain_proof.py
"""攻击链步骤的**可判定判据层**（proof contracts）。

存在理由（实测缺陷，2026-10-27）
--------------------------------
两个 chain executor 的判据都是**恒真谓词**，会把普通页面报成高危：

  `_chain_upload`：`executable = bool(text) and (not ctype or "text/html" in ctype
  or "text/plain" in ctype)` —— 6 场景 RED 对照（普通首页 / 404 页 / 无 Content-Type /
  纯文本）**全部 True**，唯一 False 是空 body。即它只排除空响应体，不区分任何上传产物。
  实测 91 份真实报告里，该分支产出 **31 条**「文件上传-可执行文件」High，evidence 全是
  「可被访问且内容为 未知类型（状态 200）」。

  `_chain_ssrf`：把 evidence 正则里的 `127.0.0.1:<port>` 当内网地址，GET 一次；
  响应首字符匹配 `^[+\\-$*:]` 或正文含 "redis" 就报「Redis 未授权」Critical。
  实测其中 2 条的 payload 是 `http://127.0.0.1:62314/sr429418/` —— 那是**本进程自己的
  OOB 监听端口**，被当成"内网目标"。且 `-NOAUTH` 同样命中该正则，语义恰好相反
  （要求认证 ≠ 未授权）。

本模块把这两处改成**按命题分层取证**，证据不足只能给 `inconclusive`，
**永不**生成 High/Critical 漏洞。设计依据见 docs/design/CHAIN_PROOF_CONTRACTS.md。

三条铁律（违反即失去工具价值）
------------------------------
1. **判据与命题一一对应**：`assess_*` 只回答它自己那条 `claim` 是否成立。
   "URL 返回非空 200" 是一条**无漏洞含义**的观测，不得升级成"上传可执行"。
2. **执行证据只能由执行产生**：`static_only` 永远不等于"已验证"；
   重算旧谓词不产生新证据。
3. **fail-closed**：任何输入缺失/畸形/异常 → `inconclusive`，绝不 `confirmed`。
"""
from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

__all__ = [
    "STRENGTH_EXECUTED_REPRODUCIBLE", "STRENGTH_EXECUTED_ONCE", "STRENGTH_STATIC_ONLY",
    "STRENGTHS", "strength_cn", "strength_rank",
    "VERDICT_PROVEN", "VERDICT_DISPROVEN", "VERDICT_INCONCLUSIVE", "VERDICTS",
    "verdict_cn",
    "EndpointRole", "classify_endpoint_role", "is_scanner_own_endpoint",
    "UPLOAD_CLAIMS", "assess_upload_artifact",
    "PROBE_ECHO_MARKER", "build_upload_probe", "extract_artifact_url",
    "SSRF_CLAIMS", "assess_ssrf",
    "REDIS_UNAUTH_CLAIMS", "assess_redis_unauth",
    "IDENTITY_BINDING_CLAIMS", "assess_identity_binding",
    "CHAIN_DOWNGRADE_RULES", "aggregate_chain_strength", "chain_downgrade_reason",
    "claim_fingerprint",
]

# ============================================================
# ============================================================
STRENGTH_EXECUTED_REPRODUCIBLE = "executed_reproducible"
STRENGTH_EXECUTED_ONCE = "executed_once"
STRENGTH_STATIC_ONLY = "static_only"

STRENGTHS: Tuple[str, ...] = (
    STRENGTH_EXECUTED_REPRODUCIBLE,
    STRENGTH_EXECUTED_ONCE,
    STRENGTH_STATIC_ONLY,
)

STRENGTH_CN: Dict[str, str] = {
    STRENGTH_EXECUTED_REPRODUCIBLE: "已执行并复现",
    STRENGTH_EXECUTED_ONCE: "已执行验证一次",
    STRENGTH_STATIC_ONLY: "未形成完整执行证据",
}


def strength_cn(value: Any) -> str:
    return STRENGTH_CN.get(str(value or ""), "未形成完整执行证据")


def strength_rank(value: Any) -> int:
    """0 = 最强。未知值按**最弱**处理（fail-closed）。"""
    v = str(value or "")
    try:
        return STRENGTHS.index(v)
    except ValueError:
        return len(STRENGTHS) - 1


# ============================================================
# ============================================================
VERDICT_PROVEN = "proven"
VERDICT_DISPROVEN = "disproven"
VERDICT_INCONCLUSIVE = "inconclusive"

VERDICTS: Tuple[str, ...] = (VERDICT_PROVEN, VERDICT_DISPROVEN, VERDICT_INCONCLUSIVE)

VERDICT_CN: Dict[str, str] = {
    VERDICT_PROVEN: "已证明",
    VERDICT_DISPROVEN: "已否证",
    VERDICT_INCONCLUSIVE: "证据不足",
}


def verdict_cn(value: Any) -> str:
    return VERDICT_CN.get(str(value or ""), "证据不足")


# ============================================================
# ============================================================
class EndpointRole:
    """端点身份（**不是**地址字符串的推断，而是显式登记的用途）。"""

    SCANNER_OWN = "scanner_own"
    LOOPBACK = "loopback"
    PRIVATE = "private"                # RFC1918
    PUBLIC = "public"
    UNKNOWN = "unknown"


_LOOPBACK_RE = re.compile(r"^(?:127\.|0\.0\.0\.0$|::1$|localhost$)", re.I)
_PRIVATE_RES = (
    re.compile(r"^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$"),
    re.compile(r"^192\.168\.\d{1,3}\.\d{1,3}$"),
    re.compile(r"^172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}$"),
)


def _scanner_own_authorities() -> frozenset:
    """本进程 OOB 监听器 ∪ **持久化端点身份表**（host:port）。

    为什么必须读持久化表：`selfhost_authorities()` 只看本进程。判据层可能在
    另一个进程里跑（报告后处理 / 独立复核 / 离线重算），此时本进程没有监听器，
    自己的 OOB 端口就会被误判成"目标内网服务"——实测 2 条 SSRF 误报的 payload
    正是上一轮进程的 `http://127.0.0.1:62314/sr.../`。

    异常 → 空集（fail-closed：宁可不排除，也不凭猜测排除）。
    """
    try:
        from vulnclaw.core import oob_channel

        return frozenset(str(a).strip().lower()
                         for a in (oob_channel.all_scanner_own_endpoints() or ()))
    except Exception:  # noqa: BLE001 - Endpoint table unavailability must not block the judgment (treated as 'unknown').
        return frozenset()


def _split_authority(value: str) -> Tuple[str, Optional[int]]:
    """从 URL 或 host:port 里取 (host, port)。畸形 → ("", None)。"""
    s = str(value or "").strip()
    if not s:
        return "", None
    if "://" in s:
        try:
            p = urlparse(s)
            host = p.hostname or ""
            port = p.port
        except Exception:  # noqa: BLE001
            return "", None
    else:
        head = s.split("/", 1)[0].split("?", 1)[0]
        if head.startswith("["):
            end = head.find("]")
            if end < 0:
                return "", None
            host = head[1:end]
            rest = head[end + 1:]
            port = None
            if rest.startswith(":") and rest[1:].isdigit():
                port = int(rest[1:])
        elif head.count(":") == 1:
            h, _, ptxt = head.partition(":")
            host, port = h, (int(ptxt) if ptxt.isdigit() else None)
        else:
            host, port = head, None
    host = (host or "").strip().lower()
    if port is not None and not (0 < int(port) <= 65535):
        return "", None
    return host, port


def is_scanner_own_endpoint(value: str) -> bool:
    """该地址是否**就是本进程自己的监听器**（OOB / 测试夹具）。

    为什么必须单独判：`127.0.0.1:62314` 在正则里与"内网服务"长得一模一样，
    但它是我们自己的回调接收器 —— 打到它上面的 200 证明的是"我们自己活着"，
    与目标服务端是否出网**毫无关系**。
    """
    host, port = _split_authority(value)
    if not host or port is None:
        return False
    own = _scanner_own_authorities()
    if not own:
        return False
    cand = f"{host}:{port}"
    return any(cand == str(a).strip().lower() for a in own)


def classify_endpoint_role(value: str) -> str:
    """给端点分类。**注意**：`LOOPBACK` 不等于"内网服务"——
    它只说明地址形态，不说明请求由谁发出、到达了谁。"""
    if is_scanner_own_endpoint(value):
        return EndpointRole.SCANNER_OWN
    host, _port = _split_authority(value)
    if not host:
        return EndpointRole.UNKNOWN
    if _LOOPBACK_RE.match(host):
        return EndpointRole.LOOPBACK
    if any(r.match(host) for r in _PRIVATE_RES):
        return EndpointRole.PRIVATE
    if re.match(r"^[a-z0-9.\-]+$", host) and "." in host:
        return EndpointRole.PUBLIC
    return EndpointRole.UNKNOWN


# ============================================================
# ============================================================
# Allowable propositions (from weak to strong). Each proposition must have its own observation.
# Do not use weak layer evidence to support strong layer propositions.
UPLOAD_CLAIMS: Tuple[Dict[str, str], ...] = (
    {
        "claim_id": "url_responds_nonempty_200",
        "text": "指定 URL 返回了非空 HTTP 200 响应",
        "requires": "status == 200 且 body 非空",
        "vuln_meaning": "无（纯观测，不构成漏洞）",
    },
    {
        "claim_id": "uploaded_artifact_retrievable",
        "text": "本次上传的产物可通过 HTTP 取回",
        "requires": "上传回执绑定该 URL，且取回内容哈希 == 本次上传内容哈希",
        "vuln_meaning": "可能（文件可被未授权取回，严重性另行判定）",
    },
    {
        "claim_id": "uploaded_code_executed",
        "text": "上传产物被服务端**执行**",
        "requires": "产物绑定成立；服务端运行上传代码后产生本次挑战特有、"
                    "可验证的计算结果；且排除静态回显/原样反射",
        "vuln_meaning": "是（RCE 影响，但仅限探针实际展示的能力）",
    },
)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(str(text or "").encode("utf-8", "replace")).hexdigest()


# Why must 'generate challenge after upload': Pre-embedding a fixed output, the server can easily deceive the check by echoing it back.
# The challenge must be determined **after the upload**, the server can only calculate it if it truly executes the probe code.
PROBE_ECHO_MARKER = "VLPROBE"
_PROBE_URL_RE = re.compile(
    r"(?:https?://[^\s\"'<>]+|/(?:uploads?|files?|media|tmp|assets)/[^\s\"'<>]+)",
    re.I,
)


def build_upload_probe(challenge: str, *, marker: str = PROBE_ECHO_MARKER) -> str:
    """构造上传探针内容（**不含答案**，只含待计算的挑战）。

    故意做成"必须被解释器执行才有输出"的形态：一个只`echo/print`挑战的
    最小脚本。若被原样返回 ⇒ 只是文件可访问；若返回的是**计算结果** ⇒ 才算执行。

    注意：这里产出的是**单一最通用形态**（文本标记），不是语言特化 payload。
    语言特化（.php/.jsp/.py）应由调用方按目标指纹选择，本函数不猜。
    """
    return "<?php echo '%s:'.('%s'); ?>" % (marker, challenge)


def extract_artifact_url(response_body: Any, *, base_url: str = "") -> str:
    """从上传响应里提取**产物 URL**。

    只认两类：绝对 URL，或 `/uploads/...` 这类常见静态目录路径（相对 base_url 补全）。
    **不做模糊猜测**：拿不到就返回空串（调用方据此判不可取回）。
    """
    text = str(response_body or "")
    m = _PROBE_URL_RE.search(text)
    if not m:
        return ""
    raw = m.group(0)
    if raw.startswith("http://") or raw.startswith("https://"):
        return raw
    if not raw.startswith("/"):
        raw = "/" + raw
    # Relative paths must be concatenated with **origin**, not the full base_url.
    origin = ""
    try:
        p = urlparse(str(base_url or ""))
        if p.scheme and p.netloc:
            origin = "%s://%s" % (p.scheme, p.netloc)
    except Exception:  # noqa: BLE001 - Abnormal base_url treated as non-origin
        origin = ""
    if not origin:
        return ""
    return origin + raw


def _norm_ctype(value: Any) -> str:
    return str(value or "").split(";", 1)[0].strip().lower()


def assess_upload_artifact(
    *,
    fetch_status: Any = None,
    fetch_body: Any = None,
    fetch_content_type: Any = None,
    upload_artifact_locator: Any = None,
    upload_content_hash: Any = None,
    challenge_expected: Any = None,
    challenge_observed: Any = None,
    challenge_generated_after_upload: bool = False,
) -> Dict[str, Any]:
    """评估「上传产物」这条链的**一条**命题。

    参数全部是**观测**，不是结论。缺任何一个绑定要素 ⇒ 该命题 `inconclusive`。

    返回::

        {"claim_id": str, "verdict": proven|disproven|inconclusive,
         "strength": executed_reproducible|executed_once|static_only,
         "observations": [...], "missing": [...], "reason": str}

    **永不**返回 High/Critical：严重性由调用方按 `claim_id` 映射，
    而 `url_responds_nonempty_200` 显式映射到"无漏洞含义"。
    """
    observations: List[Dict[str, Any]] = []
    missing: List[str] = []

    try:
        status = int(fetch_status) if fetch_status is not None else 0
    except (TypeError, ValueError):
        status = 0
    body = str(fetch_body or "")
    if status == 0:
        return {
            "claim_id": "url_responds_nonempty_200",
            "verdict": VERDICT_INCONCLUSIVE,
            "strength": STRENGTH_STATIC_ONLY,
            "observations": [],
            "missing": ["未取得响应"],
            "reason": "未取得 HTTP 响应，无法建立任何观测",
        }
    observations.append({
        "kind": "url_response",
        "status": status,
        "body_sha256": _sha256_text(body),
        "content_type": _norm_ctype(fetch_content_type),
    })

    locator = str(upload_artifact_locator or "").strip()
    up_hash = str(upload_content_hash or "").strip()
    bound = bool(locator and up_hash)
    if not bound:
        missing.append("upload_receipt（未绑定本次上传产物）")
    hash_match = bool(bound and _sha256_text(body) == up_hash)

    if bound and status == 200 and hash_match:
        observations.append({"kind": "uploaded_artifact_retrievable",
                             "locator": locator})
        retrievable = True
    else:
        retrievable = False
        if bound and status == 200 and not hash_match:
            return {
                "claim_id": "uploaded_artifact_retrievable",
                "verdict": VERDICT_DISPROVEN,
                "strength": STRENGTH_STATIC_ONLY,
                "observations": observations,
                "missing": missing,
                "reason": "取回内容哈希与本次上传内容不一致 ⇒ 该 URL 未承载本次产物",
            }

    exp = str(challenge_expected or "")
    obs = str(challenge_observed or "")
    exec_ok = bool(
        bound
        and exp
        and obs
        and challenge_generated_after_upload
        and exp == obs
        and exp not in body
    )
    if not bound:
        missing.append("artifact_binding（无法把执行结果绑到本次产物）")
    if not exp or not obs:
        missing.append("challenge（缺上传后生成的随机挑战及观测值）")
    elif not challenge_generated_after_upload:
        missing.append("challenge_ordering（挑战不是上传后生成的，可能预埋）")

    if exec_ok:
        observations.append({"kind": "uploaded_code_executed"})
        return {
            "claim_id": "uploaded_code_executed",
            "verdict": VERDICT_PROVEN,
            "strength": STRENGTH_EXECUTED_ONCE,
            "observations": observations,
            "missing": [],
            "reason": "产物绑定成立 + 上传后挑战的计算结果被观测到，且非静态回显",
        }

    if retrievable:
        return {
            "claim_id": "uploaded_artifact_retrievable",
            "verdict": VERDICT_PROVEN,
            "strength": STRENGTH_EXECUTED_ONCE,
            "observations": observations,
            "missing": missing,
            "reason": "取回内容哈希与上传内容一致 ⇒ 产物可被 HTTP 取回；"
                      "**未**证明服务端执行",
        }

    return {
        "claim_id": "url_responds_nonempty_200",
        "verdict": VERDICT_INCONCLUSIVE,
        "strength": STRENGTH_STATIC_ONLY,
        "observations": observations,
        "missing": missing or ["artifact_binding"],
        "reason": "仅取得「该 URL 返回非空 200」这一观测；该观测**不构成漏洞**，"
                  "也无法区分静态托管 / SPA 首页 / 软 404 / 脚本执行",
    }


# ============================================================
# ============================================================
SSRF_CLAIMS: Tuple[Dict[str, str], ...] = (
    {
        "claim_id": "server_side_callback_observed",
        "text": "本次输入触发了**服务端**出站请求",
        "requires": "本次输入携带唯一关联标记；可信接收端记录到对应请求；"
                    "能排除扫描器直连/浏览器访问",
        "vuln_meaning": "是（SSRF 存在性成立）",
    },
    {
        "claim_id": "internal_service_reached",
        "text": "服务端请求到达了**指定**内网服务",
        "requires": "上述因果成立 + 目的地身份被可信证据绑定（内部 canary 记录，"
                    "或绑定到指定内部服务的有效挑战响应）",
        "vuln_meaning": "是（内网可达，影响升级）",
    },
    {
        "claim_id": "internal_redis_unauthenticated",
        "text": "内网 Redis 允许**未认证**操作",
        "requires": "目的地身份成立 + 经 SSRF 通道完成有效 RESP 协议交互 + "
                    "无预先认证下观察到明确允许的操作结果",
        "vuln_meaning": "是（Critical，但必须协议级证明）",
    },
)

_REDIS_NOAUTH_RE = re.compile(r"^\s*-(?:NOAUTH|WRONGPASS|ERR\s+Client\s+sent\s+AUTH)", re.I)
_REDIS_ERR_RE = re.compile(r"^\s*-ERR\b", re.I)
_REDIS_OK_RE = re.compile(r"^\s*\+(?:OK|PONG)\b")
_REDIS_BULK_RE = re.compile(r"^\s*\$(\d+)\r?\n")
_REDIS_INT_RE = re.compile(r"^\s*:(-?\d+)\r?\n")


def _redis_semantics(text: str) -> Dict[str, Any]:
    """解析 RESP 响应**语义**（不是首字符）。

    Astra 明确：`-NOAUTH` 恰好说明要求认证，不能报未授权。
    """
    head = str(text or "")
    if not head:
        return {"kind": "empty", "unauth": False, "needs_auth": False}
    if _REDIS_NOAUTH_RE.match(head):
        return {"kind": "needs_auth", "unauth": False, "needs_auth": True}
    if _REDIS_ERR_RE.match(head):
        return {"kind": "error", "unauth": False, "needs_auth": False}
    m = _REDIS_BULK_RE.match(head)
    if m:
        return {"kind": "bulk", "length": int(m.group(1)), "unauth": False, "needs_auth": False}
    m = _REDIS_INT_RE.match(head)
    if m:
        return {"kind": "integer", "value": int(m.group(1)),
                "unauth": False, "needs_auth": False}
    if _REDIS_OK_RE.match(head):
        return {"kind": "status", "unauth": False, "needs_auth": False}
    return {"kind": "unknown", "unauth": False, "needs_auth": False}


def assess_ssrf(
    *,
    attempt_id: Any = None,
    target_url: Any = None,
    parameter: Any = None,
    evidence_text: Any = None,
    callback_observed_token: Any = None,
    callback_expected_token: Any = None,
    callback_source: Any = None,
    destination: Any = None,
    destination_internal_verified: bool = False,
    response_status: Any = None,
    response_body: Any = None,
    redis_exchange: Any = None,
) -> Dict[str, Any]:
    """评估 SSRF 链的**一条**命题。三层证据，逐层加严。

    返回同 `assess_upload_artifact` 的字段形状。

    关键拒绝规则（每一条都对应一次真实误报）：
      · `destination` 是本进程 OOB 监听器 ⇒ **不得**授予 `internal_service_reached`；
      · `evidence_text` 里出现的私网地址 ⇒ 只是**候选**，不是目的地身份；
      · 外层接口返回 200 ⇒ 不证明任何服务端出站；
      · 响应首字符 `+-$*:` ⇒ 不证明 Redis 未授权（`-NOAUTH` 语义相反）。
    """
    observations: List[Dict[str, Any]] = []
    missing: List[str] = []

    tok_exp = str(callback_expected_token or "").strip()
    tok_obs = str(callback_observed_token or "").strip()
    src = str(callback_source or "").strip().lower()

    if not tok_exp or not tok_obs:
        missing.append("causal_binding（缺本次输入的唯一关联标记或接收端记录）")
    elif tok_exp != tok_obs:
        missing.append("causal_binding（回调标记与本次输入不匹配）")
    if src and src in ("scanner", "self", "relay", "browser"):
        return {
            "claim_id": "server_side_callback_observed",
            "verdict": VERDICT_DISPROVEN,
            "strength": STRENGTH_STATIC_ONLY,
            "observations": observations,
            "missing": missing,
            "reason": f"回调来源被登记为 {src} ⇒ 该请求不是目标服务端发出的",
        }

    callback_ok = bool(tok_exp and tok_obs and tok_exp == tok_obs and src not in
                       ("scanner", "self", "relay", "browser"))
    if callback_ok:
        observations.append({"kind": "server_side_callback",
                             "token": tok_obs, "source": src or "unknown"})

    dest = str(destination or "").strip()
    role = classify_endpoint_role(dest) if dest else EndpointRole.UNKNOWN

    if role == EndpointRole.SCANNER_OWN:
        return {
            "claim_id": "server_side_callback_observed" if callback_ok
                        else "internal_service_reached",
            "verdict": VERDICT_PROVEN if callback_ok else VERDICT_INCONCLUSIVE,
            "strength": STRENGTH_EXECUTED_ONCE if callback_ok else STRENGTH_STATIC_ONLY,
            "observations": observations,
            "missing": [] if callback_ok else missing,
            "reason": f"目的地 {dest} 是本进程自己的 OOB 监听器 ⇒ "
                      "只证明服务端出站，**不得**据此授予内网可达/Redis 未授权",
        }

    if not dest:
        missing.append("destination（未取得实际目的地身份）")
    elif not destination_internal_verified:
        missing.append("destination_internal_scope（目的地内网属性未被可信证据绑定）")

    rx = redis_exchange if isinstance(redis_exchange, dict) else {}
    body = str(response_body or "")
    text_for_redis = str(rx.get("raw") or body or "")
    sem = _redis_semantics(text_for_redis)
    if sem.get("needs_auth"):
        observations.append({"kind": "redis_needs_auth"})
        return {
            "claim_id": "internal_redis_unauthenticated",
            "verdict": VERDICT_DISPROVEN,
            "strength": STRENGTH_STATIC_ONLY,
            "observations": observations,
            "missing": missing,
            "reason": "Redis 返回 NOAUTH/WRONGPASS ⇒ **要求认证**，"
                      "与「未授权」语义相反，不得报未授权",
        }

    redis_ok = bool(
        callback_ok
        and dest
        and destination_internal_verified
        and role in (EndpointRole.PRIVATE, EndpointRole.LOOPBACK)
        and rx.get("valid_protocol_exchange")
        and rx.get("no_prior_authentication")
        and rx.get("expected_operation_succeeded")
        and not sem.get("needs_auth")
    )
    if redis_ok:
        observations.append({"kind": "internal_redis_unauthenticated"})
        return {
            "claim_id": "internal_redis_unauthenticated",
            "verdict": VERDICT_PROVEN,
            "strength": STRENGTH_EXECUTED_ONCE,
            "observations": observations,
            "missing": [],
            "reason": "因果绑定 + 目的地身份 + 无认证下的有效 RESP 操作均成立",
        }

    if callback_ok and dest and destination_internal_verified:
        observations.append({"kind": "internal_service_reached", "destination": dest})
        return {
            "claim_id": "internal_service_reached",
            "verdict": VERDICT_PROVEN,
            "strength": STRENGTH_EXECUTED_ONCE,
            "observations": observations,
            "missing": missing,
            "reason": "服务端出站且目的地内网属性成立 ⇒ 内网可达；"
                      "**未**取得 Redis 协议级未授权证据",
        }

    if callback_ok:
        return {
            "claim_id": "server_side_callback_observed",
            "verdict": VERDICT_PROVEN,
            "strength": STRENGTH_EXECUTED_ONCE,
            "observations": observations,
            "missing": missing,
            "reason": "已证明服务端出站；目的地身份未成立 ⇒ 止步于此，不升级",
        }

    try:
        status = int(response_status) if response_status is not None else 0
    except (TypeError, ValueError):
        status = 0
    if status:
        observations.append({"kind": "outer_response", "status": status})
    return {
        "claim_id": "server_side_callback_observed",
        "verdict": VERDICT_INCONCLUSIVE,
        "strength": STRENGTH_STATIC_ONLY,
        "observations": observations,
        "missing": missing or ["causal_binding"],
        "reason": "外层响应状态与 evidence 文本中的私网地址均**不能**证明"
                  "服务端出站；需唯一关联标记在可信接收端被观测到",
    }


# ============================================================
# ============================================================
# 新族 1：未授权 Redis（P1-2，2026-11-30）。设计依据：
# docs/design/CHAIN_PROOF_CONTRACTS.md §3.2 命题分层。
# 与 assess_ssrf 的 redis_exchange 分支互补：那边评估「经 SSRF 通道」的协议交互，
# 这里评估**直连观测样本**（报告后处理 / 本地复核输入的响应样本）。纯函数，零网络。
REDIS_UNAUTH_CLAIMS: Tuple[Dict[str, str], ...] = (
    {
        "claim_id": "redis_info_unauth_disclosed",
        "text": "未认证连接可读取 Redis 服务器信息（INFO 含 redis_version）",
        "requires": "INFO 响应样本含可核对的 redis_version 字段，且无预先认证观测",
        "vuln_meaning": "是（存在性：未授权访问成立的最弱档，需行为层升级）",
    },
    {
        "claim_id": "redis_unauth_probe_setget",
        "text": "未认证连接可完成 SET/GET 探针键往返",
        "requires": "探针键/值为本次随机生成；SET 后 GET 读回值 == 探针值；无预先认证观测",
        "vuln_meaning": "是（行为层：未授权读写可复现）",
    },
    {
        "claim_id": "redis_unauth_write_impact",
        "text": "未认证写入产生服务端可见影响（写 key 提示）",
        "requires": "行为层成立 + 服务端对写入 key 产生明确提示（提示样本非空且非错误语义）",
        "vuln_meaning": "是（影响层：未授权可任意写，可致数据破坏/持久化 RCE）",
    },
)

_REDIS_VERSION_RE = re.compile(r"redis_version[:=]\s*[0-9A-Za-z.\-]+", re.I)


def assess_redis_unauth(
    *,
    info_sample: Any = None,
    set_response: Any = None,
    probe_key: Any = None,
    probe_value: Any = None,
    get_back: Any = None,
    write_hint: Any = None,
    no_prior_authentication: bool = False,
) -> Dict[str, Any]:
    """评估「未授权 Redis」链的**一条**命题（三层：存在性/行为/影响）。

    纯函数：输入是**响应样本与观测 dict**，零网络请求。缺样本 ⇒ `inconclusive`，
    永不凭弱信号（首字符/关键词）升级。

    阴性对照（fail-closed）：任何输入样本命中 `-NOAUTH`/`-WRONGPASS`/AUTH 错误
    语义 ⇒ `disproven` —— 要求认证恰好否证「未授权」命题（实测误报来源）。

    返回字段形状与 `assess_ssrf` 一致。
    """
    observations: List[Dict[str, Any]] = []
    missing: List[str] = []

    # ---- 阴性对照：任何样本呈现「要求认证」语义 ⇒ 否证未授权命题 ----
    for label, sample in (("info_sample", info_sample), ("set_response", set_response),
                          ("get_back", get_back), ("write_hint", write_hint)):
        sem = _redis_semantics(sample)
        if sem.get("needs_auth"):
            observations.append({"kind": "redis_needs_auth", "sample": label})
            return {
                "claim_id": "redis_info_unauth_disclosed",
                "verdict": VERDICT_DISPROVEN,
                "strength": STRENGTH_STATIC_ONLY,
                "observations": observations,
                "missing": missing,
                "reason": "样本 %s 返回 NOAUTH/WRONGPASS ⇒ **要求认证**，"
                          "与「未授权」语义相反，不得报未授权" % label,
            }

    info_text = str(info_sample or "")
    version_ok = bool(_REDIS_VERSION_RE.search(info_text))
    if info_text:
        observations.append({"kind": "redis_info_sample",
                             "redis_version_disclosed": version_ok,
                             "body_sha256": _sha256_text(info_text)})

    # ---- 第 0 层：存在性（INFO 披露 redis_version + 无预先认证观测） ----
    if not info_text:
        missing.append("info_sample（未取得 INFO 响应样本，存在性无法判定）")
    elif not version_ok:
        missing.append("redis_version（样本未披露 redis_version，不足以证明对面是 Redis）")
    if not no_prior_authentication:
        missing.append("no_prior_authentication（缺「无预先认证」观测，无法绑定『未授权』）")
    existence_ok = bool(version_ok and no_prior_authentication)
    if existence_ok:
        observations.append({"kind": "redis_info_unauth_disclosed"})

    # ---- 第 1 层：行为（SET/GET 探针键往返） ----
    key = str(probe_key or "")
    val = str(probe_value or "")
    back = str(get_back or "")
    if key and val and back and back != val:
        # 探针键写读不一致 ⇒ 该键未承载本次写入（明确否证，不是"疑似"）
        observations.append({"kind": "redis_probe_mismatch"})
        return {
            "claim_id": "redis_unauth_probe_setget",
            "verdict": VERDICT_DISPROVEN,
            "strength": STRENGTH_STATIC_ONLY,
            "observations": observations,
            "missing": missing,
            "reason": "GET 读回值与探针值不一致 ⇒ 探针键往返不成立，未证明未授权写能力",
        }
    set_sem = _redis_semantics(set_response)
    set_ok = (not str(set_response or "")) or set_sem.get("kind") not in ("error", "needs_auth")
    if str(set_response or "") and not set_ok:
        missing.append("set_response（SET 响应为错误语义，写入未成立）")
    if not (key and val and back):
        missing.append("probe_exchange（缺 SET/GET 探针键往返观测：probe_key/probe_value/get_back）")
    behavior_ok = bool(key and val and back == val and no_prior_authentication and set_ok)
    if behavior_ok:
        observations.append({"kind": "redis_unauth_probe_setget",
                             "probe_key_sha256": _sha256_text(key)})

    # ---- 第 2 层：影响（写 key 提示） ----
    hint_text = str(write_hint or "")
    hint_sem = _redis_semantics(hint_text)
    hint_ok = bool(hint_text) and hint_sem.get("kind") not in ("error", "needs_auth")
    if behavior_ok and not hint_ok:
        missing.append("write_hint（缺写 key 提示观测，影响层无法升级）")
    impact_ok = bool(behavior_ok and hint_ok)
    if impact_ok:
        observations.append({"kind": "redis_unauth_write_impact"})

    if impact_ok:
        return {
            "claim_id": "redis_unauth_write_impact",
            "verdict": VERDICT_PROVEN,
            "strength": STRENGTH_EXECUTED_ONCE,
            "observations": observations,
            "missing": missing,
            "reason": "存在性 + SET/GET 探针往返 + 写 key 提示均成立（无预先认证）"
                      "⇒ 未授权写入影响成立",
        }
    if behavior_ok:
        return {
            "claim_id": "redis_unauth_probe_setget",
            "verdict": VERDICT_PROVEN,
            "strength": STRENGTH_EXECUTED_ONCE,
            "observations": observations,
            "missing": missing,
            "reason": "SET/GET 探针键往返成立 ⇒ 未授权读写行为可复现；"
                      "**未**取得写 key 提示（影响层止步）",
        }
    if existence_ok:
        return {
            "claim_id": "redis_info_unauth_disclosed",
            "verdict": VERDICT_PROVEN,
            "strength": STRENGTH_EXECUTED_ONCE,
            "observations": observations,
            "missing": missing,
            "reason": "INFO 披露 redis_version 且无预先认证 ⇒ 未授权访问存在性成立；"
                      "**未**证明读写行为",
        }

    return {
        "claim_id": "redis_info_unauth_disclosed",
        "verdict": VERDICT_INCONCLUSIVE,
        "strength": STRENGTH_STATIC_ONLY,
        "observations": observations,
        "missing": missing or ["info_sample（未取得任何 Redis 响应样本）"],
        "reason": "样本不全：INFO 样本/无预先认证观测/探针往返任一缺失 ⇒ "
                  "存在性无法判定（fail-closed）",
    }


# ============================================================
# ============================================================
# 新族 2：身份归属绑定（P1-2，2026-11-30）。
# 影响层复用 core/idor_four_leg.evaluate_four_legs 的结论作输入（鸭式判定，
# 接受 Verdict 对象或其 to_dict() 形态）；本函数自身仍是纯函数判据层，零网络。
IDENTITY_BINDING_CLAIMS: Tuple[Dict[str, str], ...] = (
    {
        "claim_id": "owner_data_readable",
        "text": "属主的私有数据可被属主本人读取（基线观测）",
        "requires": "归属由观测绑定（resource_owner + owner_source）；"
                    "属主读取取得有效响应且命中私有标记",
        "vuln_meaning": "无（纯观测：属主能读自己的数据不构成漏洞）",
    },
    {
        "claim_id": "cross_identity_read_observed",
        "text": "属主数据可被**其他身份**读取（归属边界在行为层被突破）",
        "requires": "同一资源：属主读命中私有标记 + 另一身份读同一资源成功并读到"
                    "同一私有数据（跨身份标记命中，或响应体指纹一致）；读取者身份 != 归属",
        "vuln_meaning": "是（行为层：跨身份可读，归属边界被突破）",
    },
    {
        "claim_id": "identity_binding_ownership_broken",
        "text": "归属边界越权成立（四腿齐备，可报告）",
        "requires": "core/idor_four_leg.evaluate_four_legs 结论 reportable"
                    "（①匿名可读②低权写被拒③高权写成功④低权写高权被拒）",
        "vuln_meaning": "是（影响层：越权归属边界成立，可进入 finding 流程）",
    },
)


def _four_legs_view(verdict: Any) -> Dict[str, Any]:
    """把 evaluate_four_legs 的结论（Verdict 对象或 dict）归一成可读视图。

    None ⇒ 不可用（available=False）。字段缺失按 fail-closed 处理。
    """
    if verdict is None:
        return {"available": False, "reportable": False, "status": "", "missing_legs": []}
    if isinstance(verdict, dict):
        reportable = verdict.get("reportable")
        status = verdict.get("status")
        missing = verdict.get("missing_legs") or []
    else:
        reportable = getattr(verdict, "reportable", None)
        status = getattr(verdict, "status", None)
        missing = getattr(verdict, "missing_legs", None) or []
    return {
        "available": True,
        "reportable": bool(reportable),
        "status": str(status or ""),
        "missing_legs": [str(m) for m in missing],
    }


def _markers_hit(body: Any, markers: Any) -> bool:
    """响应体是否命中这批私有标记（dict 形态：{标记名: 匹配值}，命中任一即算）。"""
    text = str(body or "")
    if not text or not isinstance(markers, dict):
        return False
    for name, value in markers.items():
        token = str(value) if value not in (None, "") else str(name)
        if token and token in text:
            return True
    return False


def assess_identity_binding(
    *,
    resource_id: Any = None,
    resource_owner: Any = None,
    owner_source: Any = None,
    owner_read_status: Any = None,
    owner_read_body: Any = None,
    cross_identity_identity: Any = None,
    cross_identity_status: Any = None,
    cross_identity_body: Any = None,
    owner_private_markers: Any = None,
    cross_private_markers: Any = None,
    four_legs_verdict: Any = None,
) -> Dict[str, Any]:
    """评估「身份归属绑定」链的**一条**命题（三层：存在性/行为/影响）。

    纯函数：输入是**各身份的读取观测**与 `evaluate_four_legs` 结论，零网络。

    判定口径：
      · 第 0 层（存在性/基线）：属主本人能读到自己的私有数据 —— **无漏洞含义**；
      · 第 1 层（行为）：另一身份读到**同一份**私有数据 ⇒ 归属边界行为层被突破；
      · 第 2 层（影响）：四腿结论 reportable ⇒ 越权归属成立，可进 finding 流程。

    阴性对照（fail-closed）：属主数据存在且属主可读，而他人读取被**明确拒绝**
    （status≥400）⇒ `disproven`（归属绑定成立，读不到）；无响应（status=0）
    只是样本不全 ⇒ `inconclusive`。矛盾输入（四腿 reportable 但直读被拒）按
    否证优先，保守不升级。
    """
    observations: List[Dict[str, Any]] = []
    missing: List[str] = []

    owner = str(resource_owner or "").strip()
    owner_src = str(owner_source or "").strip()
    reader = str(cross_identity_identity or "").strip()
    rid = str(resource_id or "").strip()

    def _status(v: Any) -> int:
        try:
            return int(v) if v is not None else 0
        except (TypeError, ValueError):
            return 0

    owner_status = _status(owner_read_status)
    cross_status = _status(cross_identity_status)
    owner_body = str(owner_read_body or "")
    cross_body = str(cross_identity_body or "")
    owner_markers = owner_private_markers if isinstance(owner_private_markers, dict) else {}
    cross_markers = cross_private_markers if isinstance(cross_private_markers, dict) else {}

    if owner_status:
        observations.append({"kind": "owner_read", "status": owner_status,
                             "body_sha256": _sha256_text(owner_body)})
    if cross_status:
        observations.append({"kind": "cross_identity_read", "status": cross_status,
                             "reader": reader,
                             "body_sha256": _sha256_text(cross_body)})

    fl = _four_legs_view(four_legs_verdict)

    # ---- 第 0 层：属主数据可读（基线，无漏洞含义） ----
    if not owner:
        missing.append("resource_owner（缺归属身份，归属绑定不成立）")
    if not owner_src:
        missing.append("owner_source（缺归属来源，归属必须来自观测而非断言）")
    owner_read_ok = bool(owner_status > 0 and owner_status < 400 and owner and owner_src)
    owner_private_ok = bool(owner_read_ok and _markers_hit(owner_body, owner_markers))
    if owner_read_ok and not owner_private_ok:
        missing.append("owner_private_markers（属主读取未命中私有标记：数据可能是公开壳）")
    if owner_private_ok:
        observations.append({"kind": "owner_data_readable", "resource_id": rid})

    # ---- 阴性对照：他人读被明确拒绝 ⇒ 否证（优先于任何升级分支） ----
    if owner_private_ok and cross_status >= 400:
        observations.append({"kind": "cross_identity_read_denied"})
        return {
            "claim_id": "cross_identity_read_observed",
            "verdict": VERDICT_DISPROVEN,
            "strength": STRENGTH_STATIC_ONLY,
            "observations": observations,
            "missing": missing,
            "reason": "属主私有数据可读，而他人读取被明确拒绝（status=%d）⇒ "
                      "归属绑定成立，未发生跨身份读取" % cross_status,
        }

    # ---- 第 1 层：跨身份读到同一私有数据 ----
    if reader and owner and reader == owner:
        missing.append("cross_identity_identity（读取者与属主相同，不构成跨身份）")
    elif not reader:
        missing.append("cross_identity_identity（缺读取者身份）")
    reader_ok = bool(reader and (not owner or reader != owner))

    same_data = bool(_markers_hit(cross_body, cross_markers)
                     or (cross_body and owner_body
                         and _sha256_text(cross_body) == _sha256_text(owner_body)))
    if cross_status and 0 < cross_status < 400 and reader_ok and not same_data:
        missing.append("cross_private_markers（跨身份读取成功但未命中同一批私有标记，"
                       "可能只读到公开壳）")
    cross_read_ok = bool(owner_private_ok and reader_ok
                         and 0 < cross_status < 400 and same_data)
    if cross_read_ok:
        observations.append({"kind": "cross_identity_read_observed",
                             "resource_id": rid, "reader": reader})

    # ---- 第 2 层：四腿结论（影响层） ----
    impact_ok = bool(fl["available"] and fl["reportable"])
    if impact_ok:
        observations.append({"kind": "identity_binding_ownership_broken",
                             "four_legs_status": fl["status"]})
    elif fl["available"]:
        for leg in fl["missing_legs"]:
            missing.append("four_legs:%s（四腿结论未报告：缺该腿）" % leg)
        if not fl["missing_legs"]:
            missing.append("four_legs_verdict（四腿结论存在但未达 reportable）")

    if impact_ok:
        return {
            "claim_id": "identity_binding_ownership_broken",
            "verdict": VERDICT_PROVEN,
            "strength": STRENGTH_EXECUTED_ONCE,
            "observations": observations,
            "missing": [],
            "reason": "四腿齐备（evaluate_four_legs 结论 reportable）⇒ 归属边界越权成立",
        }
    if cross_read_ok:
        return {
            "claim_id": "cross_identity_read_observed",
            "verdict": VERDICT_PROVEN,
            "strength": STRENGTH_EXECUTED_ONCE,
            "observations": observations,
            "missing": missing,
            "reason": "属主私有数据被另一身份读到同一内容 ⇒ 归属边界行为层被突破；"
                      "**未**取得四腿齐备结论（影响层止步）",
        }
    if owner_private_ok:
        return {
            "claim_id": "owner_data_readable",
            "verdict": VERDICT_INCONCLUSIVE,
            "strength": STRENGTH_STATIC_ONLY,
            "observations": observations,
            "missing": missing or ["cross_identity_read"],
            "reason": "仅确立「属主数据可读」基线观测（无漏洞含义）；跨身份读取证据不足",
        }

    return {
        "claim_id": "owner_data_readable",
        "verdict": VERDICT_INCONCLUSIVE,
        "strength": STRENGTH_STATIC_ONLY,
        "observations": observations,
        "missing": missing or ["owner_read（缺属主读取观测，基线无法建立）"],
        "reason": "样本不全：归属绑定/属主读取/私有标记任一缺失 ⇒ "
                  "无法建立任何层（fail-closed）",
    }


# ============================================================
# ============================================================
# (Condition, chain level, claim_status, reason_code). The order is the priority.
CHAIN_DOWNGRADE_RULES: Tuple[Tuple[str, str, str, str], ...] = (
    ("任一必需步骤 verdict != proven",
     STRENGTH_STATIC_ONLY, VERDICT_INCONCLUSIVE, "REQUIRED_STEP_UNPROVEN"),
    ("必需步骤 proven 但来自不同执行（无完整见证）",
     STRENGTH_STATIC_ONLY, VERDICT_INCONCLUSIVE, "NO_COMPLETE_WITNESS"),
    ("全部步骤 proven 且同一次执行，但只有一次见证",
     STRENGTH_EXECUTED_ONCE, VERDICT_PROVEN, ""),
    ("全部步骤 proven 且同一次执行，且有 ≥2 次独立见证",
     STRENGTH_EXECUTED_REPRODUCIBLE, VERDICT_PROVEN, ""),
    ("有效测试条件下终点效果被明确否定且无完整见证",
     STRENGTH_STATIC_ONLY, VERDICT_DISPROVEN, "EFFECT_REFUTED"),
)


def aggregate_chain_strength(
    step_verdicts: Sequence[Dict[str, Any]],
    *,
    complete_witness_runs: Iterable[Any] = (),
    run_ids: Iterable[Any] = (),
) -> Dict[str, Any]:
    """把各步裁决聚合成整链档位。

    **核心不变量**：整链档位 = 必需步骤与必需边的最低强度，
    **且必须存在完整执行见证**（不能拼接不同执行中的成功片段）。

    `step_verdicts` 每项至少含 `claim_id` / `verdict` / `strength`，
    可选 `run_id`（用于判断是否同一次执行）。
    """
    steps = [s for s in (step_verdicts or ()) if isinstance(s, dict)]
    if not steps:
        return {
            "strength": STRENGTH_STATIC_ONLY,
            "claim_status": VERDICT_INCONCLUSIVE,
            "reason_code": "NO_STEPS",
            "reason": "链上没有任何步骤裁决",
            "failed_steps": [],
        }

    failed = [str(s.get("claim_id") or "?") for s in steps
              if str(s.get("verdict") or "") != VERDICT_PROVEN]
    if failed:
        return {
            "strength": STRENGTH_STATIC_ONLY,
            "claim_status": VERDICT_INCONCLUSIVE,
            "reason_code": "REQUIRED_STEP_UNPROVEN",
            "reason": "必需步骤未证明: " + ", ".join(failed),
            "failed_steps": failed,
        }

    runs = [str(s.get("run_id") or "") for s in steps]
    if any(not r for r in runs):
        return {
            "strength": STRENGTH_STATIC_ONLY,
            "claim_status": VERDICT_INCONCLUSIVE,
            "reason_code": "NO_COMPLETE_WITNESS",
            "reason": "步骤缺 run_id，无法证明各步来自同一次执行 ⇒ 不得拼接成链",
            "failed_steps": [],
        }
    if len(set(runs)) > 1:
        return {
            "strength": STRENGTH_STATIC_ONLY,
            "claim_status": VERDICT_INCONCLUSIVE,
            "reason_code": "NO_COMPLETE_WITNESS",
            "reason": "各步来自不同执行（run_id 不一致）⇒ 局部成功不能拼成整链",
            "failed_steps": [],
        }

    witnesses = [w for w in (complete_witness_runs or ()) if w]
    if not witnesses:
        witnesses = list(dict.fromkeys(run_ids or ())) or list(dict.fromkeys(runs))
    if len(set(witnesses)) >= 2:
        strength = STRENGTH_EXECUTED_REPRODUCIBLE
    else:
        strength = STRENGTH_EXECUTED_ONCE
    return {
        "strength": strength,
        "claim_status": VERDICT_PROVEN,
        "reason_code": "",
        "reason": ("已执行并复现（≥2 次独立见证）" if strength == STRENGTH_EXECUTED_REPRODUCIBLE
                   else "已执行验证一次（尚无第二次独立见证）"),
        "failed_steps": [],
        "witness_runs": sorted(set(witnesses)),
    }


def chain_downgrade_reason(reason_code: Any) -> str:
    """把 reason_code 翻成人话（供报告呈现）。未知码原样返回。"""
    table = {
        "NO_STEPS": "链上没有任何步骤裁决",
        "REQUIRED_STEP_UNPROVEN": "必需步骤未取得执行证据",
        "NO_COMPLETE_WITNESS": "各步证据来自不同执行，无法拼成完整见证",
        "EDGE_BINDING_UNPROVEN": "后一步未证明消费了前一步的产物/权限",
        "EFFECT_REFUTED": "在有效测试条件下，声称的效果被明确否定",
        "NO_ARTIFACT_BINDING": "未把响应绑定到本次上传产物",
        "DESTINATION_UNKNOWN": "实际目的地身份未知",
        "SCANNER_OWN_ENDPOINT": "目的地是本进程自己的监听器，不构成内网可达",
    }
    return table.get(str(reason_code or ""), str(reason_code or ""))


# ============================================================
# ============================================================
def claim_fingerprint(claim_id: Any, predicate_version: Any = "1") -> str:
    """**已废弃 —— 覆盖不足，勿用于判据冻结。**

    ⚠️ 为什么废弃（2026-10-28 实测）：本函数只覆盖
    `claim_id + predicate_version` **两个字段**。gpt-6-astra 在第二轮明确批判过这一点：

    > "只用 `claim_id + predicate_version` 不够。否则同一个判据版本被不同 `scope`
    > 或不同义务集合复用时，可能误继承旧见证。"

    即：同一判据版本被不同目标/不同义务集复用时，指纹相同 ⇒
    **旧见证会被新假设继承** ⇒ 判据冻结机制形同虚设。

    正确实现：`vulnclaw.core.hypothesis.fingerprint_predicate()`，
    覆盖 canonical(scope) + claim + alternatives + 两个判据(id/version/schema/code)
    + required_obligations。**新代码一律用它。**

    保留本函数只为兼容既有测试；生产代码零调用（已由
    `tests/test_chain_no_dead_branch.py::test_deprecated_fingerprint_is_not_used_by_production`
    钉住 —— 一旦有人在生产里用它，守卫会红）。
    """
    raw = "%s|%s" % (str(claim_id or ""), str(predicate_version or "1"))
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]
