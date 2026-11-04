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
    # 证据强度三档
    "STRENGTH_EXECUTED_REPRODUCIBLE", "STRENGTH_EXECUTED_ONCE", "STRENGTH_STATIC_ONLY",
    "STRENGTHS", "strength_cn", "strength_rank",
    # 裁决态
    "VERDICT_PROVEN", "VERDICT_DISPROVEN", "VERDICT_INCONCLUSIVE", "VERDICTS",
    "verdict_cn",
    # 端点身份
    "EndpointRole", "classify_endpoint_role", "is_scanner_own_endpoint",
    # 上传判据
    "UPLOAD_CLAIMS", "assess_upload_artifact",
    "PROBE_ECHO_MARKER", "build_upload_probe", "extract_artifact_url",
    # SSRF 判据
    "SSRF_CLAIMS", "assess_ssrf",
    # 链级降级
    "CHAIN_DOWNGRADE_RULES", "aggregate_chain_strength", "chain_downgrade_reason",
    # 通用
    "claim_fingerprint",
]

# ============================================================
# 一、证据强度三档（Astra Q3）
# ============================================================
STRENGTH_EXECUTED_REPRODUCIBLE = "executed_reproducible"
STRENGTH_EXECUTED_ONCE = "executed_once"
STRENGTH_STATIC_ONLY = "static_only"

#: 由强到弱。**排序即语义**：`aggregate_chain_strength` 取最低档。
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
# 二、裁决态（Astra Q2：proven / disproven / inconclusive）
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
# 三、端点身份表（Astra Q1：扫描器自己的监听端口不算"内网目标"）
# ============================================================
class EndpointRole:
    """端点身份（**不是**地址字符串的推断，而是显式登记的用途）。"""

    SCANNER_OWN = "scanner_own"        # 本进程的 OOB 监听器 / 测试夹具
    LOOPBACK = "loopback"              # 127.0.0.0/8（可能是目标自身，也可能是本机）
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
    except Exception:  # noqa: BLE001 - 端点表不可用不得阻断判据（按"不知道"处理）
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
        # IPv6 字面量 [::1]:8080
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
# 四、上传判据（Astra Q1：分层命题，只报能被观测证明的那一层）
# ============================================================
#: 允许报告的命题（由弱到强）。**每一条都必须有它自己的观测**，
#: 不得用弱层证据去支持强层命题。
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


#: 上传执行探针：**在目标上真实上传一个无害的"计算探针"**。
#: 为什么必须"上传后生成挑战"：预埋一个固定输出，服务端只要原样回显就能骗过检查；
#: 挑战必须在**上传之后**才确定，服务端只有真的执行了探针代码才能算出来。
PROBE_ECHO_MARKER = "VLPROBE"     # 探针产物里可识别的标记（不含答案）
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
    # 相对路径必须拼 **origin**，不是完整 base_url。
    # 实测踩过：base_url=`http://h:8080/upload` + `/uploads/x.txt`
    # 会拼成 `http://h:8080/upload/uploads/x.txt`（多一层 /upload ⇒ 取回的是
    # 上传表单页而不是产物，把"路径拼错"误表现成"产物取不回"）。
    origin = ""
    try:
        p = urlparse(str(base_url or ""))
        if p.scheme and p.netloc:
            origin = "%s://%s" % (p.scheme, p.netloc)
    except Exception:  # noqa: BLE001 - 畸形 base_url ⇒ 当作没有 origin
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

    # ---- 第 0 层：纯观测（这一层**永远**不构成漏洞） ----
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

    # ---- 第 1 层：产物可取回（需要**上传回执绑定**） ----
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
            # 取回内容与上传内容不一致 ⇒ 该 URL 上**不是**本次上传的产物
            return {
                "claim_id": "uploaded_artifact_retrievable",
                "verdict": VERDICT_DISPROVEN,
                "strength": STRENGTH_STATIC_ONLY,
                "observations": observations,
                "missing": missing,
                "reason": "取回内容哈希与本次上传内容不一致 ⇒ 该 URL 未承载本次产物",
            }

    # ---- 第 2 层：服务端执行（需要**上传后生成**的挑战 + 排除静态回显） ----
    exp = str(challenge_expected or "")
    obs = str(challenge_observed or "")
    exec_ok = bool(
        bound
        and exp
        and obs
        and challenge_generated_after_upload
        and exp == obs
        # 排除"原样反射"：期望值若出现在取回内容里，说明服务端没执行、只是回显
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

    # 只有第 0 层观测：**无漏洞含义**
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
# 五、SSRF 判据（Astra Q1：来源、目的地身份、因果绑定，三者缺一不可）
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

#: Redis 语义判定（**不用**首字符猜）。`-NOAUTH` 是"要求认证"，与"未授权"相反。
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

    # ---- 第 1 层：服务端出站（因果绑定） ----
    tok_exp = str(callback_expected_token or "").strip()
    tok_obs = str(callback_observed_token or "").strip()
    src = str(callback_source or "").strip().lower()

    if not tok_exp or not tok_obs:
        missing.append("causal_binding（缺本次输入的唯一关联标记或接收端记录）")
    elif tok_exp != tok_obs:
        missing.append("causal_binding（回调标记与本次输入不匹配）")
    if src and src in ("scanner", "self", "relay", "browser"):
        # 接收端自己报告的来源是扫描器/中继/浏览器 ⇒ 不是目标服务端发的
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

    # ---- 第 2 层：目的地身份 ----
    dest = str(destination or "").strip()
    role = classify_endpoint_role(dest) if dest else EndpointRole.UNKNOWN

    if role == EndpointRole.SCANNER_OWN:
        # 扫描器自己的监听器：回连成立，但**绝不**等于内网可达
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

    # ---- 第 3 层：Redis 未授权（协议级） ----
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

    # 仅外层 200 / evidence 文本里的私网地址 ⇒ 什么都没证明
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
# 六、链级降级规则（Astra Q3）
# ============================================================
#: (条件, 整链档位, claim_status, reason_code)。顺序即优先级。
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

    # 全部 proven —— 检查是否同一次执行（完整见证）
    runs = [str(s.get("run_id") or "") for s in steps]
    if any(not r for r in runs):
        # 缺 run_id ⇒ 无法证明是同一次执行 ⇒ 不能拼接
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
# 七、谓词指纹（冻结判据，防止"看到结果后移动球门"）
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
