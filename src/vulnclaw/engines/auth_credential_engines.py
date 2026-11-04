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

    # 常见默认凭据与极弱口令（设备/中间件默认账号 + TOP 弱口令）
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

        # 无参端点 Basic 认证探测（线1.4）：401 + WWW-Authenticate: Basic → 默认凭据走 Authorization 头
        # 候选端点 = 调用方传入 endpoints + 登录路径发现结果，缺一不可（修复 "/admin/default 漏检"：
        # Basic 认证端点不在 kwargs.endpoints 时仅靠 _discover_login_endpoints 也能命中）
        _basic_eps: List[str] = []
        for _ep in list(kwargs.get("endpoints") or []) + list(endpoints):
            if isinstance(_ep, str) and _ep:
                _basic_eps.append(_ep)
                _basic_eps.append(_ep.rstrip("/"))
        for ep in dict.fromkeys(_basic_eps):
            if not isinstance(ep, str) or not ep:
                continue
            try:
                # 2026-10-30 no_dedup：身份验证差分请求。dedup key 不含 Authorization 头
                # （_req_dedup_key 只取 method|url|body|cookie）⇒ 无凭据 401 基线与带
                # Basic 凭据的请求同键；硬靶 8091 实测 /admin/default 被回放成 401
                # （401 基线先登记），凭据循环 23 组全部"成功"拿到假 401 ⇒ FN。
                # 与 core/utils.py:2841 no_dedup bypass 的证据差分语义同口径。
                _bresp = await async_get(ep, session=session, timeout=self.TIMEOUT, no_retry=True,
                                         no_dedup=True)
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
                    # 2026-10-30 no_dedup：同上——Authorization 变体是凭据差分证据请求，
                    # 必须真实出网（换身份对照），不允许被无凭据基线的回放顶替。
                    _resp = await async_get(ep, session=session, timeout=self.TIMEOUT, no_retry=True,
                                            no_dedup=True,
                                            headers={"Authorization": f"Basic {_tok}"})
                except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                    continue
                _st = _resp[0]
                _txt = _resp[1] or ""
                _hdrs = _resp[2] if len(_resp) > 2 else {}
                # 成功判定：200/201 且与 401 基线响应体不同（Basic 无会话凭据，_is_success 的
                # session-cookie/成功词约束不适用，采用差分约束防误报）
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
                        "evidence": f"GET {ep} Authorization: Basic {username}:{password} -> HTTP {_st}（基线 401）",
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
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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

        # 与失败基线相比需有明显差异（状态不同或响应长度差异显著）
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

    #: 路径语义：命中才算"这是口令消费/重置类动作"，否则不做凭证绑定差分。
    #  写成通用语义而不是具体靶场路径——扫描器不该认识某个 fixture 的 URL。
    ACTION_PATH_RE = re.compile(
        r"reset|forgot|recover|password|passwd|activate|invite|unlock|"
        r"token|confirm|verify|找回|重置|激活|邀请|解锁|验证", re.IGNORECASE)
    #: 拒绝词：目标显式拒绝时视为"绑定校验生效"，绝不算漏洞。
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
    # 请求密码重置时的账号参数名
    ACCOUNT_PARAMS = ["username", "user", "email", "account", "login", "phone"]
    # 用户枚举响应差异信号
    ENUM_HINTS_EXIST = ["password reset", "reset link", "sent", "check your email", "验证码已发送", "重置链接已发送", "邮件已发送"]
    ENUM_HINTS_MISSING = ["not found", "does not exist", "no account", "invalid", "不存在", "未注册", "无此账号", "error", "failed"]
    # 弱重置 token 特征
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
                        status, text = resp.status, await resp.text()  # noqa: F841 - 赋值用于触发副作用或保留调试线索
                    if status in (200, 301, 302, 405):
                        # 2026-09-21：SPA 兜底页对**任意**路径都返回 200 ⇒ 若不做 catch-all 判定，
                        # 13 条 `/forgot-password /password/reset …` 字典路径会被整片判成"存在"，
                        # 后续用户枚举/弱 token 检测全在兜底页上跑（与 OAuth 那 12 条同型的误报源）。
                        if status == 200 and await _is_catch_all_safe(u, status, text, session):
                            continue
                        found.append(u)
                        break
                except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
        # 2026-10-31：用户显式给的端点必须自己进名单。原来的 scan 只探
        # RESET_ENDPOINTS 那 13 条字典路径 ⇒ 目标本身就是重置端点（自定义 API
        # 路径、fixture 端点）时 `discover_endpoints` 返回空、直接 return []，
        # 该端点**从未被检测过**（引擎线对 /logic/vuln/reset 恒 FN 的机制原因）。
        targets: List[str] = []
        if self._is_action_path(target):
            targets.append(str(target))
        try:
            endpoints = await self.discover_endpoints(target, session)
        except Exception:  # noqa: BLE001 - 端点发现失败不得阻断 target 自身探测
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
        except Exception:  # noqa: BLE001 - 解析失败按"不是目标端点"处理
            return False
        return bool(cls.ACTION_PATH_RE.search(path))

    async def _scan_reset_endpoint(self, url: str, session) -> List[Dict]:
        out = []
        # 1) 用候选账号参数发起重置，尝试做用户枚举差异对比（两批账号，低侵入）
        probed = []
        try:
            base_resp = await self._do_reset(url, "vulnclaw_probe_nonexist_9d2k1", session)
            body = str(base_resp[1] or "") if base_resp else ""
            status_none = base_resp[0] if base_resp else 0
            probed.append((body, status_none))
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            probed = []
        if probed:
            # 存在明显"不存在"提示 → 响应区分账号存在性 = 用户枚举面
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
        # 2) 重置 token 可预测/弱验证信号（在响应或 Location 中出现弱 token 特征）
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
        # 3) 重复请求无阻断/无速率限制信号（两次请求都返回可用状态 = 无验证/限速）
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
            except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
                logger.debug("suppressed exception (engine audit)")
        # 4) 凭证↔身份绑定不变量（2026-10-31 新增）：同一枚重置/激活 token 分别
        #    配两个不同身份提交，若两次都被接受、且各自的响应按所给身份生效
        #    ⇒ 绑定校验缺失 ⇒ 任何人拿到别人的 token（或别人的 token 配自己的
        #    user）都能改掉他人口令 = 越权重置。
        #    判据刻意不依赖 JSON 成功字段、不依赖 body 长度，且要求"响应回显了
        #    各自的身份"——catch-all / 兜底页不会回显身份，因此不会误报。
        try:
            bind = await self._probe_token_binding(url, session)
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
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
        # 两次都必须被接受（2xx/3xx），且都没有被显式拒绝
        if not (200 <= sa < 400 and 200 <= sb < 400):
            return None
        if self.REJECT_RE.search(ta) or self.REJECT_RE.search(tb):
            return None
        # 关键：各自响应必须按所给身份生效（否则是兜底页/无差别返回，不能算证）
        if ident_a not in ta or ident_b not in tb:
            return None
        # 同一 token 出现两次后目标是否第一次就消耗掉？若第二次被拒，上面的
        # 状态码/拒绝词已经覆盖；这里只在两次都成功时成立。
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
        parsed = _up(url)  # noqa: F841 - 赋值用于触发副作用或保留调试线索
        # 尝试 POST form；失败则回退 GET 带参数
        data = {}
        for p in self.ACCOUNT_PARAMS:
            data[p] = account
        try:
            resp = await async_post(url, data=data, session=session, timeout=8)
        except Exception:  # noqa: BLE001 - T15: 容错路径，单点异常不得中断主流程
            return None
        if isinstance(resp, tuple):
            return resp
        return (resp.status, await resp.text())


