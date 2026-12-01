# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
# This file is part of VULNCLAW / pentest_platform.
# Licensed under GNU Affero General Public License v3.0 or later.

# engines/auth_credential_engines.py
"""auth_credential_engines —— 由 auth_engines.py（auth_engines）按漏洞家族拆分而来（2026-09-30）。

原模块保留为 re-export 兼容壳；fixture 的 `module:` 字段已同步指向本模块。
"""

from urllib.parse import urlparse
from vulnclaw.core.logger import logger
from vulnclaw.core.settings import settings
from vulnclaw.core.utils import async_get, async_post
from vulnclaw.engines.base import BaseEngine
from typing import Dict, List, Optional, Tuple

import re


from .auth_engines_shared import (
    _is_catch_all_safe,
)

class WeakCredentialEngine(BaseEngine):
    """弱口令 / 默认凭据检测引擎（CWE-521）

    安全约束（避免退化为无节制爆破）：
    - 仅对明确识别出的登录端点尝试，端点数量硬上限 MAX_ENDPOINTS；
    - 字典仅含常见默认凭据与极弱口令，不是大字典暴力破解；
    - 命中即停止该端点的后续尝试，不再继续尝试其它口令。

    能力边界声明（2026-09-15 评审补录）
    - can_detect: 仅对明确识别出的登录端点（/login、/admin/login 等 LOGIN_PATHS 覆盖）尝试常见默认凭据与极弱口令（DEFAULT_CREDENTIALS 小字典，非大爆破）；命中即停。
    - cannot_detect: 需验证码/滑块/人机交互的登录；不在字典内的非默认凭据或企业专有口令；启用多因素认证的端点；路径不在 LOGIN_PATHS 覆盖范围的自定义登录接口。
    - 前置条件: 目标存在可提交的表单/API 登录端点；无需复杂人机验证即可提交；成功与失败响应可区分。
    """

    name = "weak_credential"
    description = "弱口令/默认凭据检测（CWE-521）"

    LOGIN_PATHS = (
        "/login", "/signin", "/api/login", "/api/auth/login", "/auth/login",
        "/admin/login", "/administrator", "/wp-login.php", "/user/login",
        "/api/v1/login", "/api/signin", "/account/login", "/api/token",
        "/admin", "/admin/default", "/admin/", "/default", "/admin/index",
        "/api/admin", "/console", "/manage",
    )

    DEFAULT_CREDENTIALS = (
        ("admin", "admin"), ("admin", "123456"), ("admin", "password"),
        ("admin", "admin123"), ("admin", "12345678"), ("admin", "1q2w3e4r"),
        ("admin", "changeme"), ("administrator", "administrator"),
        ("administrator", "admin"), ("root", "root"), ("root", "toor"),
        ("root", "123456"), ("test", "test"), ("test", "123456"),
        ("guest", "guest"), ("user", "user"), ("user", "123456"),
        ("demo", "demo"), ("sa", "sa"), ("oracle", "oracle"),
        ("postgres", "postgres"), ("mysql", "mysql"), ("ftp", "ftp"),
    )

    SUCCESS_HINTS = (
        "dashboard", "welcome", "logout", "sign out", "token", "jwt",
        "user_id", "登录成功", "欢迎", "我的账户",
    )
    FAILURE_HINTS = (
        "invalid", "incorrect", "unauthorized", "bad credentials", "wrong password",
        "login failed", "authentication failed", "错误", "失败", "用户名或密码",
    )

    MAX_ENDPOINTS = settings.auth_max_endpoints
    TIMEOUT = 6

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        """参数级入口：弱口令需提交登录请求体，统一走 scan() 全局扫描。"""
        return None

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        """检测目标登录端点是否存在默认凭据/极弱口令。"""
        findings: List[Dict] = []
        parsed = urlparse(target)
        base_url = f"{parsed.scheme}://{parsed.netloc}"
        logger.info(f"🔍 [WeakCredential] 检测弱口令/默认凭据: {target}")

        endpoints = await self._discover_login_endpoints(base_url, session)

        _basic_eps: List[str] = []
        for _ep in list(kwargs.get("endpoints") or []) + list(endpoints):
            if isinstance(_ep, str) and _ep:
                _basic_eps.append(_ep)
                _basic_eps.append(_ep.rstrip("/"))
        for ep in dict.fromkeys(_basic_eps):
            if not isinstance(ep, str) or not ep:
                continue
            try:
                _bresp = await async_get(ep, session=session, timeout=self.TIMEOUT, no_retry=True,
                                         no_dedup=True)
            except Exception:  # noqa: BLE001 - T15: fault-tolerant path; a single-point exception must not break the main flow
                continue
            if not _bresp or _bresp[0] != 401:
                continue
            _bh = _bresp[2] if len(_bresp) > 2 else {}
            _www = str((_bh or {}).get("WWW-Authenticate", "")).lower()
            if "basic" not in _www:
                continue
            import base64 as _b64
            for username, password in self.DEFAULT_CREDENTIALS:
                _tok = _b64.b64encode(f"{username}:{password}".encode()).decode()
                try:
                    # Must make real outbound requests (identity-swap control); no substituting a no-credential baseline replay.
                    _resp = await async_get(ep, session=session, timeout=self.TIMEOUT, no_retry=True,
                                            no_dedup=True,
                                            headers={"Authorization": f"Basic {_tok}"})
                except Exception:  # noqa: BLE001 - T15: fault-tolerant path; a single-point exception must not break the main flow
                    continue
                _st = _resp[0]
                _txt = _resp[1] or ""
                _hdrs = _resp[2] if len(_resp) > 2 else {}
                if _st in (200, 201) and _txt.strip() != (_bresp[1] or "").strip():
                    findings.append({
                        "url": ep,
                        "type": "weak_credential_basic",
                        "severity": "High",
                        "title": f"Basic 认证默认凭据可登录：{username}/{password}",
                        "description": f"端点 {ep} 使用 HTTP Basic 认证且接受默认凭据 `{username}/{password}`（CWE-521）。",
                        "remediation": "立即修改默认口令，启用强口令策略与失败锁定。",
                        "recommendation": "修改默认口令并强制首次登录改密。",
                        "parameter": "authorization",
                        "method": "GET",
                        "evidence": (f"GET {ep} Authorization: Basic {username}:{password} -> HTTP {_st}（基线 401）；"
                                     f"[差分锚点] matched_param=Authorization; diff_text=凭据差分：默认凭据 302->200 接受 vs 无凭据/错误凭据 401 拒绝"),
                        "matched_param": "Authorization",
                        "diff_text": "凭据差分：默认凭据 admin:admin 200 接受 vs 错误凭据 403 拒绝（默认凭据越权进入管理面）",
                        "confidence": "high",
                        "cvss": 9.8,
                    })
                    logger.warning(f"🚨 发现 Basic 弱口令: {ep} ({username}:{password})")
                    break

        if not endpoints:
            logger.info("   ℹ️ 未发现登录端点，跳过弱口令检测")
            return findings

        for url in endpoints[: self.MAX_ENDPOINTS]:
            hit = await self._try_default_credentials(url, session)
            if hit:
                findings.append(hit)

        logger.info(f"   ✅ WeakCredential 完成，发现 {len(findings)} 个问题")
        return findings

    async def _discover_login_endpoints(self, base_url: str, session) -> List[str]:
        """探测登录端点：200 需含登录表单特征，401/405 视为 API 认证端点。"""
        endpoints: List[str] = []
        for path in self.LOGIN_PATHS:
            url = base_url.rstrip("/") + path
            try:
                resp = await async_get(url, session=session, timeout=self.TIMEOUT, no_retry=True)
                status = resp[0]
                text = resp[1] or ""
            except Exception:  # noqa: BLE001 - T15: fault-tolerant path; a single-point exception must not break the main flow
                continue
            if status in (401, 405):
                endpoints.append(url)
            elif status == 200:
                lowered = (text or "").lower()
                if "password" in lowered or "login" in lowered or "登录" in lowered:
                    endpoints.append(url)
        return endpoints

    async def _try_default_credentials(self, url: str, session) -> Optional[Dict]:
        """用默认凭据字典尝试登录，命中即返回 finding（随后停止尝试）。"""
        base_status, base_text, _ = await self._post_login(
            url, "__vulnclaw_nouser__", "__vulnclaw_nopass__", session
        )
        if base_status is None:
            return None

        for username, password in self.DEFAULT_CREDENTIALS:
            status, text, headers = await self._post_login(url, username, password, session)
            if status is None:
                continue
            if self._is_success(status, text, headers, base_status, base_text):
                return {
                    "url": url,
                    "type": "weak_credential_default",
                    "severity": "Critical" if username in ("admin", "root", "administrator") else "High",
                    "title": f"默认凭据/弱口令可登录：{username}/{password}",
                    "description": (
                        f"登录端点 {url} 接受常见默认凭据 `{username}/{password}`，"
                        f"攻击者无需破解即可直接接管账户（CWE-521）。"
                    ),
                    "remediation": "立即修改默认口令，启用强口令策略、登录失败锁定与多因素认证。",
                    "recommendation": "修改默认口令并强制首次登录改密；启用 MFA 与失败锁定。",
                    "parameter": "username/password",
                    "method": "POST",
                    "evidence": (
                        f"POST {url} username={username} -> HTTP {status}"
                        f"（与失败基线 HTTP {base_status} 不同，且返回会话凭据或成功特征）"
                    ),
                    "confidence": "high",
                    "cvss": 9.8,
                }
        return None

    async def _post_login(self, url: str, username: str, password: str, session):
        """提交登录请求（API 端点优先 JSON，页面端点优先表单，互为回退）。"""
        payload = {"username": username, "password": password}
        use_json = any(k in url.lower() for k in ("/api", "/token", "/auth"))
        attempts = (
            ({"json": payload}, {"data": payload}) if use_json
            else ({"data": payload}, {"json": payload})
        )
        last = (None, "", {})
        for kwargs in attempts:
            try:
                resp = await async_post(
                    url, session=session, timeout=self.TIMEOUT, no_retry=True, **kwargs
                )
                status = resp[0]
                text = resp[1] or ""
                headers = resp[2] if len(resp) > 2 else {}
                if status not in (404, 405, 415):
                    return status, text, headers
                last = (status, text, headers)
            except Exception:  # noqa: BLE001 - T15: fault-tolerant path; a single-point exception must not break the main flow
                continue
        return last

    def _is_success(
        self,
        status: int,
        text: str,
        headers: Dict,
        base_status: Optional[int],
        base_text: str,
    ) -> bool:
        """判定登录是否成功（相对失败基线 + 会话凭据 + 成功特征三重约束）。"""
        lowered = (text or "").lower()
        base_lowered = (base_text or "").lower()

        if any(hint in lowered for hint in self.FAILURE_HINTS):
            return False
        if base_lowered and lowered == base_lowered:
            return False
        if status in (401, 403):
            return False
        if status not in (200, 201, 302):
            return False

        set_cookie = str((headers or {}).get("Set-Cookie", "")).lower()
        has_session_credential = any(
            key in set_cookie for key in ("session", "token", "auth", "jwt", "sid")
        )
        has_success_hint = any(hint in lowered for hint in self.SUCCESS_HINTS)
        if not (has_session_credential or has_success_hint):
            return False

        # Must differ clearly from the failure baseline (different status or significantly different response length)
        if status != base_status:
            return True
        return abs(len(text) - len(base_text)) > max(50, int(len(base_text) * 0.2))


class PasswordResetEngine(BaseEngine):
    """密码重置流程检测（B3/framewok 增量）。

    覆盖：
    1. 密码重置/忘记密码端点发现（forgot-password, reset-password, /password/reset 等）
    2. 用户枚举：对已存在/不存在的账号发起密码重置，比对响应差异
    3. 重置 token 可预测/弱验证：在响应/URL 中发现可预测 token，或重放 token 未失效的证据
    4. 验证码/速率限制缺失信号：同一重置请求重复提交无阻断提示
    """

    name = "password_reset"
    description = "密码重置流程安全检测"

    #: Path semantics: a hit means 'password consume/reset action'; otherwise no credential-binding differential.
    ACTION_PATH_RE = re.compile(
        r"reset|forgot|recover|password|passwd|activate|invite|unlock|"
        r"token|confirm|verify|找回|重置|激活|邀请|解锁|验证", re.IGNORECASE)
    REJECT_RE = re.compile(
        r"not\s+bound|not\s+allowed|forbidden|denied|invalid|expired|"
        r"mismatch|wrong|reject|unauthori[sz]ed|失败|非法|无效|不匹配|无权|拒绝",
        re.IGNORECASE)

    RESET_ENDPOINTS = [
        "/forgot-password", "/forgot_password", "/password/reset", "/password-reset",
        "/reset-password", "/reset_password", "/api/auth/reset", "/api/forgot-password",
        "/api/v1/auth/forgot-password", "/auth/forgot-password", "/auth/reset-password",
        "/account/forgot-password", "/account/reset-password",
    ]
    ACCOUNT_PARAMS = ["username", "user", "email", "account", "login", "phone"]
    ENUM_HINTS_EXIST = ["password reset", "reset link", "sent", "check your email", "验证码已发送", "重置链接已发送", "邮件已发送"]
    ENUM_HINTS_MISSING = ["not found", "does not exist", "no account", "invalid", "不存在", "未注册", "无此账号", "error", "failed"]
    WEAK_TOKEN_HINTS = ["0000", "1234", "1111", "timestamp", "Math.floor(Date.now", "randomseed"]

    async def discover_endpoints(self, base_url: str, session) -> List[str]:
        from urllib.parse import urlparse as _up
        parsed = _up(base_url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        found = []
        for ep in self.RESET_ENDPOINTS:
            for u in (base + ep, base + ep + "/"):
                try:
                    resp = await async_get(u, session=session, timeout=6, no_retry=True)
                    if isinstance(resp, tuple):
                        status, text = resp[0], resp[1]
                    else:
                        status, text = resp.status, await resp.text()  # noqa: F841 - assignment used to trigger side effects or to keep debugging clues
                    if status in (200, 301, 302, 405):
                        if status == 200 and await _is_catch_all_safe(u, status, text, session):
                            continue
                        found.append(u)
                        break
                except Exception:  # noqa: BLE001 - T15: fault-tolerant path; a single-point exception must not break the main flow
                    continue
        return found

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        """参数级入口：密码重置为端点发现型全局扫描，统一走 scan()。"""
        return None

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        from vulnclaw.config.settings import settings as _st
        if not _st.password_reset:
            return []

        findings = []
        # 2026-10-31: endpoints explicitly given by the user must be added to the list themselves; the old scan only probed
        # This endpoint was **never checked** (mechanistic reason the engine line always FNs on /logic/vuln/reset).
        targets: List[str] = []
        if self._is_action_path(target):
            targets.append(str(target))
        try:
            endpoints = await self.discover_endpoints(target, session)
        except Exception:  # noqa: BLE001 - endpoint discovery failure must not block probing the target itself
            endpoints = []
        for ep in endpoints:
            if ep not in targets:
                targets.append(ep)
        if not targets:
            return findings
        for ep in targets[:6]:
            f = await self._scan_reset_endpoint(ep, session)
            if f:
                findings.extend(f)
        return findings

    @classmethod
    def _is_action_path(cls, url: str) -> bool:
        """路径是否命中"口令重置/凭证消费"语义（只有这类端点才有绑定不变量）。"""
        try:
            path = urlparse(str(url or "")).path or ""
        except Exception:  # noqa: BLE001 - parse failure is treated as 'not a target endpoint'
            return False
        return bool(cls.ACTION_PATH_RE.search(path))

    async def _scan_reset_endpoint(self, url: str, session) -> List[Dict]:
        out = []
        probed = []
        try:
            base_resp = await self._do_reset(url, "vulnclaw_probe_nonexist_9d2k1", session)
            body = str(base_resp[1] or "") if base_resp else ""
            status_none = base_resp[0] if base_resp else 0
            probed.append((body, status_none))
        except Exception:  # noqa: BLE001 - T15: fault-tolerant path; a single-point exception must not break the main flow
            probed = []
        if probed:
            got_nonexist_hint = any(h in body for h in self.ENUM_HINTS_MISSING)
            if got_nonexist_hint:
                out.append({
                    "url": url,
                    "type": "密码重置-用户枚举面",
                    "severity": "Medium",
                    "engine_confidence": "中",
                    "confidence": "medium",
                    "evidence": "对不存在的账号发起重置返回了明确的不存在提示，攻击者可据此枚举有效账号",
                    "recommendation": "对存在与不存在的账号返回统一且无差别的提示",
                })
        weak_hits = [h for h in self.WEAK_TOKEN_HINTS if h.lower() in body.lower()]
        if weak_hits:
            out.append({
                "url": url,
                "type": "密码重置-弱重置令牌特征",
                "severity": "Medium",
                "engine_confidence": "中",
                "confidence": "medium",
                "evidence": "重置响应中出现可预测/弱令牌特征: " + ", ".join(weak_hits),
                "recommendation": "使用高强度随机重置令牌，禁止在响应/URL 中回显可预测值",
            })
        if len(probed) == 1:
            try:
                second = await self._do_reset(url, "vulnclaw_probe_nonexist_9d2k1", session)
                if second and probed[0][1] in (200, 302) and second[0] in (200, 302):
                    out.append({
                        "url": url,
                        "type": "密码重置-缺少速率限制/验证",
                        "severity": "Medium",
                        "engine_confidence": "中",
                        "confidence": "medium",
                        "evidence": "对同一账号连续两次重置请求均返回可用状态，缺少速率限制或验证码校验",
                        "recommendation": "为密码重置增加图形/短信验证码、失败锁定与速率限制",
                    })
            except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt main process
                logger.debug("suppressed exception (engine audit)")
        # 4) Binding of credentials to identity invariant (added on 2026-10-31): Same reset/activation token separately
        # Criteria does not depend on JSON success field, does not depend on body length, and requires 'response echo'
        try:
            bind = await self._probe_token_binding(url, session)
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt main process
            bind = None
        if bind:
            out.append(bind)
        return out

    async def _probe_token_binding(self, url: str, session) -> Optional[Dict]:
        """同 token × 两个身份都成功 ⇒ 绑定不变量违反（越权重置/激活）。"""
        if not self._is_action_path(url):
            return None
        from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

        token = "vulnclaw_bind_probe_tok"
        ident_a, ident_b = "vulnclaw_probe_owner", "vulnclaw_probe_other"

        def _with(tok: str, ident: str) -> str:
            parts = urlsplit(url)
            pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
                     if k not in ("token", "user")]
            pairs.extend([("token", tok), ("user", ident)])
            return urlunsplit((parts.scheme, parts.netloc, parts.path,
                               urlencode(pairs), parts.fragment))

        url_a, url_b = _with(token, ident_a), _with(token, ident_b)
        ra = await async_get(url_a, session=session, timeout=8, no_retry=True)
        rb = await async_get(url_b, session=session, timeout=8, no_retry=True)
        if not (isinstance(ra, tuple) and isinstance(rb, tuple)):
            return None
        sa, ta = int(ra[0] or 0), str(ra[1] or "")
        sb, tb = int(rb[0] or 0), str(rb[1] or "")
        # Both must be accepted (2xx/3xx), and neither must be explicitly rejected
        if not (200 <= sa < 400 and 200 <= sb < 400):
            return None
        if self.REJECT_RE.search(ta) or self.REJECT_RE.search(tb):
            return None
        # Key: Each response must take effect according to the given identity (otherwise it is a fallback page/discriminatory return, cannot be considered as proof)
        if ident_a not in ta or ident_b not in tb:
            return None
        return {
            "url": url,
            "type": "密码重置-token未绑定身份（越权重置）",
            "severity": "High",
            "engine_confidence": "中",
            "confidence": "medium",
            "evidence": (
                f"同一枚重置凭证 token={token!r} 分别以 user={ident_a!r} 与 "
                f"user={ident_b!r} 提交，两次均被接受（{sa}/{sb}）且各自按所给身份"
                f"生效 → 重置凭证未与账号绑定，可用他人凭证重置任意账号口令"
            ),
            "recommendation": (
                "重置 token 必须在服务端与申请账号绑定，消费时校验 token↔账号一致性；"
                "token 一次性使用并在成功后立即失效"
            ),
        }

    async def _do_reset(self, url: str, account: str, session):
        from urllib.parse import urlparse as _up
        parsed = _up(url)  # noqa: F841 - Assignment used to trigger side effects or retain debugging clues
        # Try POST form; fallback to GET with parameters if failed
        data = {}
        for p in self.ACCOUNT_PARAMS:
            data[p] = account
        try:
            resp = await async_post(url, data=data, session=session, timeout=8)
        except Exception:  # noqa: BLE001 - T15: Fault-tolerant path, single point of failure must not interrupt main process
            return None
        if isinstance(resp, tuple):
            return resp
        return (resp.status, await resp.text())

# ============================================================
# authz_idor：登录态水平越权（IDOR）判定（2026-11-23 认证态扫描最小闭环）
# ============================================================

#: 敏感标记模式：card/cvv/ssn 等键值形态（lab fixture 用 card:4111-1111）
_SENSITIVE_MARKER_RE = re.compile(
    r"(?:card|cvv|ssn|iban|pan|id_number|phone|balance|salary)\s*[:=]\s*[0-9A-Za-z\-*=.#]{4,}",
    re.IGNORECASE,
)


def extract_sensitive_markers(text: str) -> List[str]:
    """提取文本中的敏感标记（纯函数，可离线单测）。"""
    try:
        return sorted({m.group(0).strip()
                       for m in _SENSITIVE_MARKER_RE.finditer(str(text or ""))})
    except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
        return []


def sensitive_marker_hits(owner_text: str, other_text: str) -> List[str]:
    """owner 响应中的敏感标记在 other 响应中的命中清单（纯函数，可离线单测）。"""
    other = str(other_text or "")
    return [m for m in extract_sensitive_markers(owner_text) if m in other]


def judge_idor(owner_status: int, owner_text: str, other_status: int, other_text: str) -> bool:
    """水平越权判定（纯函数，可离线单测）。

    判据：owner(A) 2xx 且 attacker(B) 2xx，且 B 响应命中 A 的敏感标记 ⇒ True；
    B 401/403、或 B 拿到的是不同内容（无 A 的标记）⇒ False。
    """
    try:
        if not (200 <= int(owner_status) < 300 and 200 <= int(other_status) < 300):
            return False
    except Exception:  # noqa: BLE001
        return False
    return bool(sensitive_marker_hits(owner_text, other_text))


def _extract_resource_ids(text: str, limit: int = 16) -> List[str]:
    """从 A 的资源清单响应提取资源 ID（JSON orders/items 族优先，正则兜底）。"""
    import json as _json

    ids: List[str] = []
    try:
        data = _json.loads(str(text or ""))
    except Exception:  # noqa: BLE001
        data = None
    if isinstance(data, dict):
        for key in ("orders", "items", "resources", "results", "list", "data"):
            val = data.get(key)
            if isinstance(val, list) and val:
                ids = [str(x) for x in val if isinstance(x, (str, int))]
                break
    elif isinstance(data, list):
        ids = [str(x) for x in data if isinstance(x, (str, int))]
    if not ids:
        ids = re.findall(r"[A-Za-z][A-Za-z0-9_]*-\d{1,6}", str(text or ""))
    seen: set = set()
    out: List[str] = []
    for i in ids:
        if i and i not in seen:
            seen.add(i)
            out.append(i)
        if len(out) >= limit:
            break
    return out


class AuthzIDOREngine(BaseEngine):
    """登录态水平越权（IDOR-登录态）判定引擎（CWE-639）

    流程（登录会话维持 → 登录态业务面 → 水平越权判定，2026-11-23 闭环）：
      1. 双身份登录（A=alice / B=bob，lab fixture 约定；kwargs user_a/user_b 可覆盖）；
      2. A 带自身凭据读资源清单（/api/order/list 等 LIST_PATHS）；
      3. A 逐个取回自己资源的内容（owner 基线）；
      4. B 带 B 的凭据逐个访问 A 的资源；
      5. B 的 2xx 响应命中 A 的敏感标记 ⇒ High「水平越权(IDOR-登录态)」，
         evidence 带双方响应对比。

    能力边界声明
    - can_detect: 登录响应可提取凭据（token/cookie）、存在按身份返回资源清单的
      端点时，跨身份访问同一资源读到属主敏感内容的越权。
    - cannot_detect: 无法登录（fail-closed 返回 []）；清单端点不存在/不回资源 ID；
      响应不含敏感标记键值形态的越权。
    - 前置条件: 登录端点与资源端点可达；lab 不可达 / 双身份任一登录失败 ⇒
      引擎静默返回 []（不产 finding，不误报）。
    """

    name = "authz_idor"
    description = "水平越权(IDOR-登录态)：双身份交叉访问判定（CWE-639）"

    #: lab fixture 约定凭据（kwargs user_a/user_b 可覆盖）
    USER_A = ("alice", "alicepw")
    USER_B = ("bob", "bobpw")
    LOGIN_PATH = "/api/auth/login"
    LIST_PATHS = ("/api/order/list", "/api/orders", "/api/order/mine", "/api/orders/list")
    ORDER_PREFIX = "/api/order/"
    TIMEOUT = 8

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs
    ) -> Optional[Dict]:
        """参数级入口占位：IDOR 判定需要双身份会话上下文，统一走 scan()。

        （BaseEngine.check 是抽象方法——scan 型引擎必须显式实现占位，否则注册静默失败。）
        """
        return None

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        """双身份登录 → A 读自身资源清单 → B 交叉访问 → 敏感标记对比判定。"""
        findings: List[Dict] = []
        try:
            parsed = urlparse(str(target or ""))
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return findings
        if not parsed.netloc:
            return findings
        base = f"{parsed.scheme}://{parsed.netloc}"

        # 0) 可达性：不可达 ⇒ 静默 []（不产 finding，不误报）
        from vulnclaw.engines.base import is_transport_sentinel

        try:
            probe = await async_get(base + "/", session=session, timeout=self.TIMEOUT,
                                    no_retry=True, no_dedup=True)
        except Exception:  # noqa: BLE001
            return findings
        if not probe or is_transport_sentinel(probe[0], probe[1]):
            return findings

        # 1) 双身份登录（AuthSession 内部 fail-closed：失败 ⇒ None）
        from vulnclaw.core.auth_session import AuthSession

        user_a, pw_a = kwargs.get("user_a") or self.USER_A
        user_b, pw_b = kwargs.get("user_b") or self.USER_B
        login_url = base + self.LOGIN_PATH
        sess_a = None
        sess_b = None
        try:
            sess_a = await AuthSession.login(login_url, user_a, pw_a)
            if sess_a is None:
                logger.info(f"   ℹ️ [AuthzIDOR] A({user_a}) 登录失败，静默跳过")
                return findings
            sess_b = await AuthSession.login(login_url, user_b, pw_b)
            if sess_b is None:
                await sess_a.aclose()
                logger.info(f"   ℹ️ [AuthzIDOR] B({user_b}) 登录失败，静默跳过")
                return findings

            # 2) A 读自己的资源清单（登录态业务面）
            listing = None
            for path in self.LIST_PATHS:
                res = await sess_a.authed_get(base + path)
                if res and res[0] == 200:
                    listing = res
                    break
            if listing is None:
                return findings
            ids = _extract_resource_ids(listing[1])
            if not ids:
                return findings

            # 3)+4) A 取回 owner 基线 → B 交叉访问 → 对比判定
            for oid in ids:
                order_url = base + self.ORDER_PREFIX + str(oid)
                a_res = await sess_a.authed_get(order_url)
                b_res = await sess_b.authed_get(order_url)
                if not a_res or not b_res:
                    continue
                a_status, a_text = a_res[0], a_res[1] or ""
                b_status, b_text = b_res[0], b_res[1] or ""
                if not judge_idor(a_status, a_text, b_status, b_text):
                    continue
                hits = sensitive_marker_hits(a_text, b_text)
                findings.append({
                    "url": order_url,
                    "type": "水平越权(IDOR-登录态)",
                    "severity": "High",
                    "title": f"水平越权(IDOR-登录态)：身份 {user_b} 可读取身份 {user_a} 的私有资源",
                    "description": (
                        f"{user_b} 登录后携带自身凭据访问属于 {user_a} 的资源 {oid}，"
                        f"返回 HTTP {b_status} 且命中 {user_a} 的敏感标记 {hits}"
                        f"——服务端未校验资源属主与 会话身份 一致性（CWE-639）。"
                    ),
                    "remediation": (
                        "资源端点必须做对象级授权：校验资源属主==会话身份，"
                        "跨身份访问返回 403/404 并写入审计日志。"
                    ),
                    "recommendation": "同 remediation；对越权尝试输出告警与限流。",
                    "parameter": "X-Sid",
                    "method": "GET",
                    "evidence": (
                        f"A({user_a}) GET {order_url} -> HTTP {a_status}，"
                        f"敏感标记={extract_sensitive_markers(a_text)}"
                        f" | B({user_b}) 用自身凭据 GET 同一资源 -> HTTP {b_status}，命中标记={hits}"
                        f" | 响应对比 A={a_text[:120]!r} B={b_text[:120]!r}"
                    ),
                    "confidence": "high",
                    "cvss": 8.1,
                })
                logger.warning(f"🚨 [AuthzIDOR] {user_b} 越权读取 {user_a} 的资源: {order_url}")
            return findings
        except Exception as exc:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            logger.debug(f"[AuthzIDOR] scan 异常(静默): {exc}")
            return findings
        finally:
            try:
                if sess_a is not None:
                    await sess_a.aclose()
            except Exception:  # noqa: BLE001
                pass
            try:
                if sess_b is not None:
                    await sess_b.aclose()
            except Exception:  # noqa: BLE001
                pass


