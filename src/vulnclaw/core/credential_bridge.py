"""P1-7 credential bridge: pure extraction of suspected credentials from findings.

从 finding 的 evidence/detail/url 字段中用正则提取疑似凭证：
password=/passwd=/token=/secret=/accessKey=、authorization: Bearer、
actuator env 的 key=value 形态（JSON / YAML / query 三种呈现都覆盖）。
占位符值（PLACEHOLDER/xxx/changeme/******）不收，按 value 去重。

extract_credentials 为纯函数（零网络、零 settings）。
build_sessions_from_findings / build_sessions_from_findings_sync 为 P1-7 尾巴
接线（异步/同步入口）：把抽取到的凭据接入 auth_session.AuthSession 会话池
（password→登录探测；token/bearer→直接重放；secret/access_key→skipped），
供 authz/four-legs 鉴权测试复用。接线层只调用 auth_session 现有 API，不改其结构。
"""

from __future__ import annotations

import asyncio
import json
import re
from dataclasses import dataclass
from typing import Any, Optional, Sequence, Tuple

from vulnclaw.core.auth_session import AuthSession

__all__ = [
    "extract_credentials",
    "build_sessions_from_findings",
    "build_sessions_from_findings_sync",
    "SessionInfo",
]

# 占位符值（大小写不敏感），不算疑似凭证
_PLACEHOLDER_VALUES = frozenset({"placeholder", "xxx", "changeme", "******"})

# key=value 形态：覆盖 password / passwd / secret / token / accessKey
_KV_RE = re.compile(
    r"(?P<key>[A-Za-z0-9_.\-]*"
    r"(?:pass(?:word|wd)|secret|token|access[_-]?key)"
    r"[A-Za-z0-9_.\-]*)"
    r"[\"']?\s*[:=]\s*[\"']?"
    r"(?P<value>[^\s\"'&,;}]+)",
    re.IGNORECASE,
)

# authorization: Bearer <jwt>
_BEARER_RE = re.compile(
    r"authorization[\"']?\s*[:=]\s*[\"']?bearer\s+(?P<value>[A-Za-z0-9._\-]+)",
    re.IGNORECASE,
)

_TEXT_FIELDS = ("evidence", "detail", "url")
_MIN_VALUE_LEN = 2


def _kind_for(key: str) -> str:
    lowered = key.lower()
    if "access" in lowered and "key" in lowered:
        return "access_key"
    if "pass" in lowered:
        return "password"
    if "secret" in lowered:
        return "secret"
    return "token"


def _is_placeholder(value: str, key: str) -> bool:
    lowered = value.lower()
    if lowered in _PLACEHOLDER_VALUES:
        return True
    tail = re.split(r"[-_.]", key)[-1]
    return lowered == tail.lower()


def _scan_text(text: str):
    """在一段文本上扫描，产出 (value, kind, key) 三元组。"""
    for match in _BEARER_RE.finditer(text):
        yield match.group("value"), "bearer", "authorization"
    for match in _KV_RE.finditer(text):
        key = match.group("key")
        yield match.group("value"), _kind_for(key), key


def _to_text(raw) -> str:
    if isinstance(raw, str):
        return raw
    try:
        return json.dumps(raw, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(raw)


def extract_credentials(findings: list[dict]) -> list[dict]:
    """从 findings 提取疑似凭证，按 value 去重（保留首次出现）。

    输出元素结构: {value, kind, source_url, source_type}
    非 dict 元素静默跳过；缺省 source_type 记为 "finding"。
    """
    results: list[dict] = []
    seen: set[str] = set()
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        source_url = str(finding.get("url") or "")
        source_type = str(finding.get("source_type") or "finding")
        for field in _TEXT_FIELDS:
            raw = finding.get(field)
            if not raw:
                continue
            for value, kind, key in _scan_text(_to_text(raw)):
                if len(value) < _MIN_VALUE_LEN:
                    continue
                if _is_placeholder(value, key):
                    continue
                if value in seen:
                    continue
                seen.add(value)
                results.append(
                    {
                        "value": value,
                        "kind": kind,
                        "source_url": source_url,
                        "source_type": source_type,
                    }
                )
    return results


# ==================================================================
# P1-7 尾巴：凭据 → auth_session 会话池自动登录（接线层）
# ==================================================================

#: token 型凭据（token/bearer）可直接构造重放会话，无需登录探测
_TOKEN_KINDS = frozenset({"token", "bearer"})
#: password 型凭据走 AuthSession.login 登录探测
_LOGIN_KINDS = frozenset({"password"})
#: secret/access_key 无独立登录语义（登录端点/协议未知），只记录不建会话
_SKIP_KINDS = frozenset({"secret", "access_key"})

#: token 重放会话的缺省身份标识（凭据来源通常没有对应账号名）
_TOKEN_IDENTITY = "recovered-token"

#: password 登录探测的候选登录端点（按常见度排序，首个成功即停）
DEFAULT_LOGIN_PATHS: Tuple[str, ...] = (
    "/api/auth/login",
    "/api/login",
    "/login",
    "/auth/login",
)

#: password 登录探测的候选用户名（凭据通常只泄露密码，账号名靠常见值探测）
DEFAULT_LOGIN_USERNAMES: Tuple[str, ...] = ("admin", "user", "root")


@dataclass
class SessionInfo:
    """一次「凭据 → 会话」构建的结果记录（成功/失败/跳过三态）。

    status 取值:
      - "session":       会话已建立（session 字段有效，供 authz/four-legs 复用）
      - "login_failed":  password 探测全部失败（session=None，detail 记原因）
      - "skipped":       凭据类型无独立登录语义（secret/access_key）
    """

    value: str
    kind: str
    source_url: str
    source_type: str
    status: str
    session: Optional[AuthSession] = None
    detail: Optional[str] = None


def _token_session(base_url: str, cred: dict) -> AuthSession:
    """token/bearer 凭据 → 直接构造重放会话（零网络；authed_get 按需自建连接）。"""
    return AuthSession(
        login_url=base_url,
        username=_TOKEN_IDENTITY,
        identity=_TOKEN_IDENTITY,
        token=str(cred.get("value") or ""),
        token_field=None,
        login_mode="token_replay",
        cookies={},
        session=None,          # 惰性：authed_get 自建/自关连接，不长期持有
        authed=True,
        _owns_session=False,
    )


async def build_sessions_from_findings(
    findings: list[dict],
    base_url: str,
    *,
    timeout: float = 5.0,
    login_paths: Optional[Sequence[str]] = None,
    usernames: Optional[Sequence[str]] = None,
) -> list[SessionInfo]:
    """扫描发现凭据后自动建会话（P1-7 尾巴），供鉴权类引擎复用。

    流程：extract_credentials 抽取（按 value 去重）→ 按 kind 路由：
      - token/bearer：直接构造 AuthSession 重放会话（零网络探测）；
      - password：对 base_url + 候选登录路径 × 候选用户名 依次
        AuthSession.login 探测，首个成功即停；全部失败记 login_failed
        （fail-closed，不抛异常）；
      - secret/access_key：记 skipped。
    单条凭据构建失败不影响其余凭据（逐条隔离）。
    返回的 AuthSession：password 登录成功的会话持有自有连接，用完请
    aclose()；token 重放会话不持有连接，无需关闭。
    本函数只调用 auth_session 现有 API，不改其结构。
    """
    results: list[SessionInfo] = []
    paths = tuple(login_paths) if login_paths else DEFAULT_LOGIN_PATHS
    users = tuple(usernames) if usernames else DEFAULT_LOGIN_USERNAMES
    for cred in extract_credentials(findings):
        kind = str(cred.get("kind") or "")
        info = SessionInfo(
            value=str(cred.get("value") or ""),
            kind=kind,
            source_url=str(cred.get("source_url") or ""),
            source_type=str(cred.get("source_type") or ""),
            status="skipped",
        )
        if kind in _SKIP_KINDS:
            info.detail = f"kind={kind} 无独立登录语义，仅留存报告层"
            results.append(info)
            continue
        if kind in _TOKEN_KINDS:
            info.status = "session"
            info.session = _token_session(base_url, cred)
            info.detail = "token_replay（直接重放；是否被服务端接受由下游验证）"
            results.append(info)
            continue
        if kind not in _LOGIN_KINDS:
            info.detail = f"未知 kind={kind}，保守跳过"
            results.append(info)
            continue
        # ---- password：登录探测（fail-closed，逐条隔离） ----
        session: Optional[AuthSession] = None
        detail: Optional[str] = None
        for path in paths:
            login_url = (base_url or "").rstrip("/") + path
            for user in users:
                try:
                    session = await AuthSession.login(
                        login_url, user, str(cred.get("value") or ""), timeout=timeout
                    )
                except Exception as exc:  # noqa: BLE001 - 单凭据失败不拖垮整个池
                    session = None
                    detail = f"login error: {exc}"
                if session is not None:
                    detail = f"login ok via {login_url} (user={user})"
                    break
            if session is not None:
                break
        info.status = "session" if session is not None else "login_failed"
        info.session = session
        info.detail = detail or "全部候选登录端点/用户名探测失败"
        results.append(info)
    return results


def build_sessions_from_findings_sync(
    findings: list[dict],
    base_url: str,
    **kwargs: Any,
) -> list[SessionInfo]:
    """build_sessions_from_findings 的同步包装（asyncio.run），供同步编排链路调用。"""
    return asyncio.run(build_sessions_from_findings(findings, base_url, **kwargs))


# ---------------------------------------------------------------- P3-tail 接线
def register_credentials_to_session_manager(
    findings: list[dict],
    mgr: Any,
    *,
    domain: str = "",
    role_prefix: str = "credbridge",
) -> list[SessionInfo]:
    """把 findings 里带身份声明的 token/bearer 注册为候选第二身份（P3 尾巴接线）。

    接线语义（只复用既有入口，不改 SessionManager / IdentityMatrix 结构）：
      · extract_credentials 抽取 → 仅取 token/bearer 两类（有重放语义）；
      · 用 identity_matrix 的 JWT 声明工具验证「带身份声明」——取不到 sub/user
        等声明的 token 不注册（不凑数，保持 fail-closed 纪律）；
      · 注册走 SessionManager.add_session(token_dict=...)，role 唯一
        （role_prefix + 主体摘要）；重复主体不重复注册；
      · 返回逐条 SessionInfo（status=session / skipped + detail），不抛异常。
    L4 阶梯（identity_matrix._lad_reuse）随后可自然消费这些角色。
    """
    from vulnclaw.core.biz_oracle.identity_matrix import (
        _lad_identity_claim,
        _lad_token_claims,
    )

    results: list[SessionInfo] = []
    seen_subjects: set = set()
    for cred in extract_credentials(findings):
        kind = str(cred.get("kind") or "")
        value = str(cred.get("value") or "")
        info = SessionInfo(value=value, kind=kind,
                           source_url=str(cred.get("source_url") or ""),
                           source_type=str(cred.get("source_type") or ""),
                           status="skipped")
        if kind not in ("token", "bearer"):
            info.detail = f"kind={kind} 无重放语义，接线层跳过"
            results.append(info)
            continue
        claims = _lad_token_claims(value)
        subject = _lad_identity_claim(claims) if claims else ""
        if not subject:
            info.detail = "token 无身份声明（sub/user/uid…），不注册（不凑数）"
            results.append(info)
            continue
        if subject in seen_subjects:
            info.detail = f"主体 {subject} 已注册过，去重跳过"
            results.append(info)
            continue
        role = f"{role_prefix}_{_safe_slug(subject)}"
        token_dict = {"Authorization": f"Bearer {value}"} if kind == "bearer" else {"X-Auth-Token": value}
        try:
            mgr.add_session(role=role, token_dict=token_dict, domain=domain or None)
            seen_subjects.add(subject)
            info.status = "session"
            info.detail = f"registered role={role} (subject={subject})"
        except Exception as exc:  # noqa: BLE001 - 单条注册失败不拖垮其余凭据
            info.status = "skipped"
            info.detail = f"add_session failed: {exc}"
        results.append(info)
    return results


def _safe_slug(text: str, limit: int = 12) -> str:
    """主体名压成安全 role 片段（与 identity_matrix._lad_slug 同语义，避免循环 import）。"""
    out = "".join(c for c in str(text or "").lower() if c.isalnum())
    return out[:limit] or "x"

