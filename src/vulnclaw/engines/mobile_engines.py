# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/mobile_engines.py
"""
移动端 API 安全检测引擎

检测 iOS / Android 移动端 API 常见漏洞：
1. 弱认证（Weak Authentication）：URL 携带令牌、JWT 未签名(alg=none)、认证依赖 UA、匿名可达
2. 明文传输（Cleartext Traffic）：http + 业务 JSON 明文端点；https 缺 HSTS 单列 Low
3. 越权（Broken Object Level Authorization）：BOLA/IDOR **差分判定**
   （双 ID 均 2xx + 归属字段差异 + 非空壳三判据同时成立才报；仅可枚举 => Info）

规则库：rules/mobile_weak_auth.yaml（可独立编辑，无需改动引擎代码）
"""

import base64
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlparse

import yaml

from vulnclaw.core.logger import logger
from vulnclaw.core.utils import async_get
from vulnclaw.engines.base import BaseEngine

_RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "mobile_weak_auth.yaml"

_MOBILE_API_MARKERS = ("/api/", "/mobile/", "/app/", "/v1/", "/v2/", "/v3/", "/v4/")
_MOBILE_UA_MARKERS = ("ios", "iphone", "ipad", "android", "okhttp", "dart", "flutter")
_WEAK_TOKEN_HEADERS = ("x-api-key", "apikey", "api_key", "client-secret", "client_secret", "access-key")

# ------------------------------------------------------------
# 差分判定阈值与词表（纯数据，可独立调参，不需要改检测逻辑）
# ------------------------------------------------------------
_EVIDENCE_MAX = 400          # finding.evidence 上限（要求 <=400 字符）
_BUSINESS_MIN_CHARS = 40     # 归一化 JSON 长度阈值：低于此值视为空壳/模板

_AUTH_PROBE_PATHS = ("", "/api", "/api/v1", "/mobile", "/me", "/user")
_RESTRICTED_PROBE_PATHS = ("/user", "/me", "/api/me", "/api/user", "/account")
_BOLA_OBJECTS = ("users", "accounts", "orders", "items", "messages", "profiles")

_MOBILE_UA = ("VulnClaw-Mobile/1.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) "
              "AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148")
_DESKTOP_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
               "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")

_TOKEN_QUERY_KEYS = frozenset({
    "api_key", "apikey", "key", "secret", "client_secret", "token",
    "access_token", "auth_token", "id_token", "session", "sessionid", "jwt",
})

# 归属/标识类字段：BOLA 差分只认这些字段的**取值差异**（同形 => 不是越权）
_IDENTITY_FIELDS = frozenset({
    "id", "_id", "uuid", "guid", "objectid", "object_id", "key",
    "owner", "owner_id", "ownerid", "user", "user_id", "userid", "uid",
    "account_id", "accountid", "tenant_id", "tenantid", "customer_id",
    "member_id", "created_by", "author", "author_id", "email", "username",
})

# 归属类字段（比 _IDENTITY_FIELDS 更窄）：命中差异 => Critical；仅 id 差异 => High
_OWNERSHIP_FIELDS = frozenset({
    "owner", "owner_id", "ownerid", "user", "user_id", "userid", "uid",
    "account_id", "accountid", "tenant_id", "tenantid", "customer_id",
    "member_id", "created_by", "author", "author_id", "email", "username",
})

# 业务字段：响应体至少含一个，才不是"空壳/模板"
_BUSINESS_FIELDS = frozenset({
    "id", "_id", "uuid", "name", "title", "email", "username", "user_id", "owner_id",
    "price", "amount", "total", "balance", "quantity", "qty", "status", "state",
    "created_at", "updated_at", "phone", "address", "order_id", "order_no",
    "items", "data", "result", "records", "content", "message", "token", "sku",
})

_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")

_ID_PATH_RE = re.compile(
    r"(?i)/(users?|accounts?|orders?|items?|profiles?|posts?|products?|messages?|files?|devices?|tickets?)/"
    r"(\d{1,10}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})[/?]?"
)


def _bump_object_id(url: str) -> Optional[str]:
    """将 URL 中最后一个对象 ID 递增（1 -> 2，UUID -> 全 0 的 2），失败返回 None。"""
    m = _ID_PATH_RE.search(url)
    if not m:
        return None
    start, end = m.start(2), m.end(2)
    ident = m.group(2)
    if ident.isdigit():
        new_id = str(int(ident) + 1)
    else:
        new_id = "00000000-0000-0000-0000-000000000002"
    return url[:start] + new_id + url[end:]


# ------------------------------------------------------------
# 差分证据的纯函数层（零 IO：响应体判别 / 归属字段差分 / 令牌特征）
# ------------------------------------------------------------
def _clip(text: Any, limit: int = _EVIDENCE_MAX) -> str:
    """把证据压成单行并截断（finding.evidence 上限 400 字符）。"""
    return " ".join(str(text or "").split())[:limit]


def _hdrs_lower(headers: Any) -> Dict[str, str]:
    try:
        return {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    except Exception:  # noqa: BLE001 - 畸形 header 容器不得中断检测
        return {}


def _json_obj(text: str) -> Optional[Any]:
    """只在响应确实是 JSON 结构时返回对象；HTML 错误页 / 纯文本一律 None。"""
    stripped = (text or "").strip()
    if not stripped or stripped[0] not in "[{":
        return None
    try:
        obj = json.loads(stripped)
    except Exception:  # noqa: BLE001
        return None
    return obj if isinstance(obj, (dict, list)) else None


def _is_json_response(text: str, headers: Any) -> bool:
    return "json" in _hdrs_lower(headers).get("content-type", "") or _json_obj(text) is not None


def _walk_scalars(obj: Any, prefix: str = "") -> Dict[str, Any]:
    """把 JSON 拍平成 路径->标量。列表最多取前 10 项，避免巨型响应拖慢判定。"""
    out: Dict[str, Any] = {}
    if isinstance(obj, dict):
        for key, val in obj.items():
            path = f"{prefix}.{str(key).lower()}" if prefix else str(key).lower()
            if isinstance(val, (dict, list)):
                out.update(_walk_scalars(val, path))
            elif val is not None:
                out[path] = val
    elif isinstance(obj, list):
        for idx, val in enumerate(obj[:10]):
            out.update(_walk_scalars(val, f"{prefix}[{idx}]"))
    return out


def _leaf_of(path: str) -> str:
    return path.rsplit(".", 1)[-1].split("[", 1)[0]


def _business_fields(obj: Any) -> set:
    return {_leaf_of(p) for p in _walk_scalars(obj)} & _BUSINESS_FIELDS


def _has_business_field(obj: Any) -> bool:
    """弱认证判定口径：JSON 里至少一个业务字段（空对象 {} / 纯 error 页不算）。"""
    return bool(_business_fields(obj))


def _is_business_body(obj: Any) -> bool:
    """判据 (c)：响应体不是空壳/模板 —— 长度过阈值且含至少一个业务字段。"""
    if obj is None or not _business_fields(obj):
        return False
    try:
        normalized = json.dumps(obj, ensure_ascii=False, sort_keys=True)
    except Exception:  # noqa: BLE001
        return False
    return len(normalized) > _BUSINESS_MIN_CHARS


def _identity_projection(obj: Any) -> Dict[str, str]:
    scalars = _walk_scalars(obj)
    projection: Dict[str, str] = {}
    for path, val in scalars.items():
        token = str(val).strip().lower()
        if _leaf_of(path) in _IDENTITY_FIELDS and token:
            projection[path] = token
    return projection


def _identity_diff(obj_a: Any, obj_b: Any) -> List[str]:
    """判据 (b)：两个响应体在对象归属/标识字段上必须存在差异。

    同形响应（同一实体的两份拷贝、或路由压根忽略 ID 的公共数据）差集为空，
    因此不构成越权证据 —— 旧实现"URL+1 后 200 就报"的 FP 根因就在这里。
    """
    proj_a, proj_b = _identity_projection(obj_a), _identity_projection(obj_b)
    diff = {
        _leaf_of(path)
        for path, val in proj_a.items()
        if proj_b.get(path) and proj_b[path] != val
    }
    return sorted(diff)


def _identity_sample(obj: Any, limit: int = 120) -> str:
    projection = _identity_projection(obj)
    if not projection:
        return "{}"
    pairs = ", ".join(f"{_leaf_of(p)}={v}" for p, v in sorted(projection.items())[:3])
    return pairs[:limit]


def _decode_jwt_header(segment: str) -> Optional[Dict[str, Any]]:
    try:
        padded = segment + "=" * (-len(segment) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        obj = json.loads(raw.decode("utf-8", "ignore"))
    except Exception:  # noqa: BLE001
        return None
    return obj if isinstance(obj, dict) else None


def _jwt_unsigned(text: str, headers: Any = None) -> Optional[Tuple[str, str]]:
    """弱认证 (b)：alg=none 或签名段为空 => 服务端未校验签名。"""
    blobs = [str(text or ""), " ".join(_hdrs_lower(headers).values())]
    for blob in blobs:
        for match in _JWT_RE.finditer(blob):
            token = match.group(0)
            parts = token.split(".")
            if len(parts) < 3:
                continue
            header = _decode_jwt_header(parts[0])
            if not header:
                continue
            alg = str(header.get("alg") or "").strip().lower()
            signature = parts[2]
            if alg in ("none", "") or not signature:
                reason = f"alg={alg or 'missing'}, signature={'empty' if not signature else 'present'}"
                return token[:160], reason
    return None


def _mask_secret(value: Any) -> str:
    raw = str(value or "")
    return "***" if len(raw) <= 6 else raw[:3] + "***" + raw[-2:]


def _redact_url(url: str) -> str:
    """证据里回显 URL 时把已知凭据参数打码（否则证据本身就是一次泄露）。"""
    try:
        parsed = urlparse(str(url or ""))
        if not parsed.query:
            return str(url or "")
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        redacted = "&".join(
            f"{key}={_mask_secret(val) if key.strip().lower() in _TOKEN_QUERY_KEYS else val}"
            for key, val in pairs
        )
        return parsed._replace(query=redacted).geturl()
    except Exception:  # noqa: BLE001
        return str(url or "")


def _token_in_url(url: str) -> Optional[Tuple[str, str]]:
    """弱认证 (a)：令牌/密钥出现在 URL query（纯本地判定，不发请求）。"""
    try:
        params = parse_qsl(urlparse(str(url or "")).query, keep_blank_values=True)
    except Exception:  # noqa: BLE001
        return None
    for key, val in params:
        if str(key).strip().lower() in _TOKEN_QUERY_KEYS and str(val).strip():
            return str(key), _mask_secret(val)
    return None


async def _safe_get(url: str, session, headers: Any = None) -> Optional[Tuple[int, str, Any]]:
    """单点容错 GET：异常 / 畸形返回统一归一为 None，不打断其它检测。"""
    try:
        resp = await async_get(url, session=session, headers=headers, timeout=8, no_retry=True)
    except Exception as exc:  # noqa: BLE001 - T15: 单点网络异常不得中断主流程
        logger.debug(f"[Mobile] 请求异常 {url}: {exc}")
        return None
    if not resp:
        return None
    try:
        status = int(resp[0])
    except (TypeError, ValueError, IndexError):
        return None
    text = str(resp[1] or "") if len(resp) > 1 else ""
    headers_raw = resp[2] if len(resp) > 2 else {}
    return status, text, (headers_raw or {})


def _draft(rule: Dict[str, Any], *, url: str, method: str, evidence: str,
           confidence: str, kinds: List[str],
           severity_override: Optional[str] = None,
           extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """统一 finding 形状：rule_id / evidence(<=400) / evidence_kinds 必带。"""
    rule = rule or {}
    draft: Dict[str, Any] = {
        "url": url,
        "type": str(rule.get("type") or rule.get("name") or method),
        "severity": str(severity_override or rule.get("severity") or "info").capitalize(),
        "rule_id": str(rule.get("id") or method),
        "engine_confidence": confidence,
        "manual_review": str(confidence) not in ("高", "high"),  # 2026-11-22 高置信之外一律待人工验证
        "confidence": confidence,
        "evidence": _clip(evidence),
        "evidence_kinds": list(kinds),
        "method": method,
        "remediation": str(rule.get("remediation") or "").strip(),
    }
    if extra:
        draft.update(extra)
    return draft


def _emit(findings: List[Dict], draft: Dict[str, Any]) -> None:
    """唯一发射点（T1 发射瓶颈：本文件保持单个 findings.append）。"""
    findings.append(draft)


class MobileAPIEngine(BaseEngine):
    """移动端 API 安全检测引擎 - 弱认证 / 明文传输 / 越权。"""

    name = "mobile_api"
    description = "移动端 API 安全检测（弱认证 / 明文传输 / 越权）"

    def __init__(self):
        super().__init__()
        self._rules: Dict[str, Any] = {}

    async def check(self, url, param, normal_resp, parsed_query, session, **kwargs):
        return None

    # ------------------------------------------------------------
    # ------------------------------------------------------------
    def _load_rules(self) -> Dict[str, Any]:
        if self._rules:
            return self._rules
        try:
            with open(_RULES_PATH, "r", encoding="utf-8") as f:
                loaded = yaml.safe_load(f) or {}
            self._rules = loaded.get("mobile_weak_auth") or {}
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"⚠️ [Mobile] 规则库加载失败 {_RULES_PATH.name}: {exc}")
            self._rules = {}
        return self._rules

    def _rule(self, section: str, key: str) -> Dict[str, Any]:
        rules = self._load_rules()
        for item in rules.get(section, []) or []:
            if isinstance(item, dict) and item.get("id") == key:
                return item
        return {}

    def _rule_or(self, section: str, key: str, name: str, severity: str,
                 remediation: str = "") -> Dict[str, Any]:
        """规则库缺项时的兜底（id 与 yaml 对齐，供 finding.rule_id 使用）。"""
        rule = self._rule(section, key)
        if rule:
            return rule
        return {"id": key, "name": name, "severity": severity, "remediation": remediation}

    # ------------------------------------------------------------
    # ------------------------------------------------------------
    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        """扫描移动端 API：弱认证 / 明文传输 / 越权。"""
        findings: List[Dict] = []
        self._load_rules()
        base = target.rstrip("/")
        parsed = urlparse(base)

        logger.info(f"   🚀 [Mobile] 移动端 API 安全检测: {base}")

        try:
            findings.extend(await self._check_weak_auth(base, session))
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[Mobile] 弱认证检测异常: {exc}")

        try:
            findings.extend(await self._check_cleartext(base, parsed, session))
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[Mobile] 明文传输检测异常: {exc}")

        try:
            findings.extend(await self._check_broken_object_auth(base, session))
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[Mobile] 越权检测异常: {exc}")

        logger.info(f"   ✅ [Mobile] 移动端 API 检测完成，发现 {len(findings)} 个问题")
        return findings

    # ------------------------------------------------------------
    # ------------------------------------------------------------
    async def _check_weak_auth(self, base: str, session) -> List[Dict]:
        """弱认证：URL 令牌 / 匿名可达 / JWT 未签名 / 认证依赖 UA。"""
        findings: List[Dict] = []

        # (a) 令牌出现在 URL query —— 纯本地判定，不需要任何请求。
        url_token = _token_in_url(base)
        if url_token:
            rule = self._rule_or("weak_auth", "token_in_url", "认证令牌出现在 URL", "medium",
                                 "令牌改放 Authorization 头，服务端拒绝从 query 读取凭据，历史链接轮换密钥。")
            _emit(findings, _draft(
                rule,
                url=base,
                method="mobile_token_in_url",
                confidence="中",
                kinds=["request_url"],
                evidence=(f"API 端点把认证凭据放在 URL query（{url_token[0]}={url_token[1]}），"
                          f"凭据会进入访问日志/Referer/代理缓存: {_redact_url(base)}"),
            ))

        # (b) 匿名可达：无需认证即返回业务 JSON（空壳 JSON 不算）。
        anon_rule = self._rule_or("weak_auth", "anonymous_access", "API 匿名可达", "high",
                                  "对移动端 API 统一接入认证网关，匿名请求一律 401。")
        for path in _AUTH_PROBE_PATHS:
            url = base + path
            resp = await _safe_get(url, session)
            if resp is None:
                continue
            status, text, headers = resp
            if status != 200 or not _is_json_response(text, headers):
                continue
            obj = _json_obj(text)
            # 弱认证只要求"返回了业务字段"；BOLA/明文才用长度 + 字段的双重空壳闸门。
            if not _has_business_field(obj):
                continue
            fields = sorted(_business_fields(obj))[:3]
            _emit(findings, _draft(
                anon_rule,
                url=url,
                method="mobile_anonymous_access",
                confidence="高",
                kinds=["status_code", "response_body"],
                evidence=(f"API 端点匿名可达且返回业务 JSON（HTTP {status}，业务字段 {fields}）: {url}"),
                extra={"response_snippet": _clip(text, 200)},
            ))
            break

        # (c) JWT alg=none / 空签名：令牌自己声明"未校验签名"。
        jwt_rule = self._rule_or("weak_auth", "jwt_alg_none", "JWT 未签名（alg=none）", "high",
                                 "服务端固定签名算法白名单，拒绝 alg=none 与空签名段。")
        jwt_hit = None
        for url in (base, base + "/api", base + "/me"):
            resp = await _safe_get(url, session)
            if resp is None:
                continue
            jwt_hit = _jwt_unsigned(resp[1], resp[2])
            if jwt_hit:
                break
        if jwt_hit:
            token, reason = jwt_hit
            _emit(findings, _draft(
                jwt_rule,
                url=base,
                method="mobile_jwt_alg_none",
                confidence="高",
                kinds=["response_body", "token_structure"],
                evidence=f"响应中 JWT 未校验签名（{reason}）: {token}",
            ))

        # (d) 认证依赖 User-Agent：移动端 UA 401 / 桌面 UA 200 => UA 被当成授权依据。
        ua_rule = self._rule_or("weak_auth", "mobile_ua_auth_bypass", "认证依赖 User-Agent", "medium",
                                 "禁止以 User-Agent 作为认证/授权依据，鉴权只看会话与令牌。")
        for path in _RESTRICTED_PROBE_PATHS:
            url = base + path
            mobile = await _safe_get(url, session, headers={"User-Agent": _MOBILE_UA})
            desktop = await _safe_get(url, session, headers={"User-Agent": _DESKTOP_UA})
            if mobile is None or desktop is None:
                continue
            if mobile[0] == 401 and 200 <= desktop[0] < 300:
                _emit(findings, _draft(
                    ua_rule,
                    url=url,
                    method="mobile_ua_auth_bypass",
                    confidence="中",
                    kinds=["status_code", "diff_divergence"],
                    evidence=(f"同一接口仅切换 User-Agent 即由 401 变为 {desktop[0]}："
                              f"移动端 UA 被拒、桌面 UA 放行 => 认证依赖 UA: {url}"),
                    extra={"ua_diff": {"mobile": mobile[0], "desktop": desktop[0]}},
                ))
                break
        return findings

    # ------------------------------------------------------------
    # ------------------------------------------------------------
    async def _check_cleartext(self, base: str, parsed, session) -> List[Dict]:
        """明文传输：真实 http + 业务 JSON 才算；https 缺 HSTS 单列 Low。"""
        findings: List[Dict] = []
        if parsed.scheme not in ("http", "https"):
            return findings

        resp = await _safe_get(base, session)
        status = resp[0] if resp else 0
        text = resp[1] if resp else ""
        headers = resp[2] if resp else {}

        if parsed.scheme == "http":
            # 判据：http + 响应体是业务 JSON。仅凭 scheme 就把跳转页/静态首页判"明文 API"
            # 是历史 FP 来源（http 首页 301 到 https、或空壳 {} 也报过）。
            if 200 <= status < 300 and _is_business_body(_json_obj(text)):
                rule = self._rule_or("cleartext", "http_transport", "移动端明文传输", "high",
                                     "服务端全站升级 HTTPS 并 301/308；客户端开启 ATS / 关闭 usesCleartextTraffic。")
                _emit(findings, _draft(
                    rule,
                    url=base,
                    method="mobile_cleartext_http",
                    confidence="高",
                    kinds=["status_code", "response_body"],
                    evidence=(f"API 使用 http 明文传输且返回业务 JSON（HTTP {status}），"
                              f"移动端流量可被中间人窃听/篡改: {base}"),
                ))
            return findings

        # https：只在拿到真实响应头后判 HSTS，且只落 Low，绝不因此报"明文传输"。
        if resp is None or not (100 <= status < 500):
            return findings
        if not _hdrs_lower(headers).get("strict-transport-security", "").strip():
            rule = self._rule_or("cleartext", "missing_hsts", "移动端 API 缺少 HSTS", "low",
                                 "响应头添加 Strict-Transport-Security: max-age=31536000; includeSubDomains")
            _emit(findings, _draft(
                rule,
                url=base,
                method="mobile_missing_hsts",
                confidence="低",
                kinds=["response_header", "status_code"],
                evidence=f"HTTPS API 未启用 Strict-Transport-Security（HTTP {status}）: {base}",
            ))
        return findings

    # ------------------------------------------------------------
    # ------------------------------------------------------------
    async def _check_broken_object_auth(self, base: str, session) -> List[Dict]:
        """BOLA/IDOR 差分判定：双 ID 2xx + 归属字段差异 + 非空壳，三者同时成立才报。"""
        findings: List[Dict] = []
        bola_rule = self._rule_or("broken_object_auth", "object_id_access", "对象级越权", "high",
                                  "服务端基于会话校验对象归属（当前用户 ID 与资源 owner_id 比对）；统一使用 UUID。")
        enum_rule = self._rule_or("broken_object_auth", "object_id_enumerable", "对象 ID 可枚举", "info",
                                  "改用不可枚举 UUID 并加访问频控；确认响应体不含他人数据。")

        candidates: List[str] = [base] if _ID_PATH_RE.search(base) else [
            f"{base}/{obj}/1" for obj in _BOLA_OBJECTS
        ]

        for url in candidates:
            alt_url = _bump_object_id(url)
            if not alt_url or alt_url == url:
                continue
            resp_a = await _safe_get(url, session)
            resp_b = await _safe_get(alt_url, session)
            if resp_a is None or resp_b is None:
                continue
            (status_a, text_a, _), (status_b, text_b, _) = resp_a, resp_b
            # 判据 (a)：两个不同对象 ID 都必须 2xx；两份同形 4xx/5xx 错误页不算越权。
            if not (200 <= status_a < 300 and 200 <= status_b < 300):
                continue
            obj_a, obj_b = _json_obj(text_a), _json_obj(text_b)
            # 判据 (c)：响应体不得是空壳/模板（长度过阈值 + 至少一个业务字段）。
            if not (_is_business_body(obj_a) and _is_business_body(obj_b)):
                continue
            diff = _identity_diff(obj_a, obj_b)
            if diff:
                # 判据 (b)：归属/标识字段确有差异 = 两个不同实体都被读到 => 越权。
                severity = "Critical" if any(field in _OWNERSHIP_FIELDS for field in diff) else "High"
                match = _ID_PATH_RE.search(url)
                _emit(findings, _draft(
                    bola_rule,
                    url=url,
                    method="mobile_bola_idor",
                    confidence="高",
                    kinds=["response_body", "diff_divergence", "status_code"],
                    severity_override=severity,
                    evidence=(f"两个对象 ID 均返回 2xx 且归属字段不同（{', '.join(diff[:3])}）"
                              f"=> 服务端未校验对象归属(BOLA/IDOR): {url} vs {alt_url}; "
                              f"A={_identity_sample(obj_a)} B={_identity_sample(obj_b)}"),
                    extra={
                        "pair": [url, alt_url],
                        "parameter": (match.group(1) + "/" + match.group(2)) if match else "",
                        "evidence_diff": diff,
                    },
                ))
                break
            # 只有"两个 ID 都 2xx 且归属字段无差异" => 仅可枚举提示（Info），绝不升格为越权。
            _emit(findings, _draft(
                enum_rule,
                url=url,
                method="mobile_object_id_enumerable",
                confidence="低",
                kinds=["response_body", "status_code"],
                evidence=(f"多个对象 ID 返回同形 JSON（HTTP {status_a}/{status_b}，归属字段无差异），"
                          f"端点更像公共数据或忽略 ID 的路由；仅可枚举，不构成越权: {url} vs {alt_url}"),
                extra={"pair": [url, alt_url]},
            ))
            break
        return findings


__all__ = ["MobileAPIEngine"]
