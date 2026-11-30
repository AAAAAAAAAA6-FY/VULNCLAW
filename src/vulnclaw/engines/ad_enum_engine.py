"""Read-only Active Directory and SMB enumeration engine.

⛔ 授权语义（2026-10-09 修正，对齐 `docs/records/incidents/2026-10-07-allowed-scope-treated-as-authorization.md`）：
**授权 = 上界 ∧ 显式目标，缺一不可。**
`ALLOWED_SCOPE` 只是"最多只许碰这些域"的**上界**，本身不构成发包许可；
真正的许可来自调用方显式传入的 `authorities`（本轮目标）。

⚠️ 此处**不能**用 `url_in_scope(target, authorities)` 充当授权判定：
`url_in_scope` 对回环地址**一律放行**（`core/http_client.py:121-122`，为本地靶场保留），
于是 `authorities=["unrelated.example.com"]` + `target=127.0.0.1` 会被放行 —— fail-open。
故授权半边用本模块自己的 `_authority_allows`（**无回环豁免**，且**端口须一致**）。

样本型引擎才需要 `requires_artifact=True`；本引擎是**目标型**（吃 host），保持默认 False。
"""
from __future__ import annotations

import asyncio
import importlib
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import quote, urlparse

from vulnclaw.core.http_client import parse_scope, url_in_scope
from vulnclaw.core.logger import logger
from vulnclaw.engines.ad_attack_path import (
    analyze_ad_attack_paths,
    missing_attribute_report,
)
from vulnclaw.engines.base import BaseEngine

__all__ = ["ADEnumEngine"]

_LDAP_PORT = 389
_SMB_PORT = 445
_UAC_ACCOUNTDISABLE = 0x00000002
_UAC_PASSWD_NOTREQD = 0x00000020
_UAC_PASSWD_CANT_CHANGE = 0x00000040
_UAC_ENCRYPTED_TEXT_PWD_ALLOWED = 0x00000080
_UAC_DONT_EXPIRE_PASSWORD = 0x00010000
_UAC_TRUSTED_FOR_DELEGATION = 0x00080000
_UAC_NOT_DELEGATED = 0x00100000
_UAC_DONT_REQ_PREAUTH = 0x00400000
_UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x01000000
_UAC_SERVER_TRUST_ACCOUNT = 0x00002000   # 域控（DC）的机器账户标志位

#: 判断"这台机器有没有 LAPS"的**仅有**两项属性（旧版 LAPS / Windows LAPS）。
_LAPS_ATTRIBUTES: Tuple[str, ...] = ("ms-Mcs-AdmPwd", "msLAPS-Password")

#: `domain` 这条查询由 `_query_domain_object()` 单独执行一次（与
#: ms-DS-MachineAccountQuota 合并成**同一次** search）。
#: ⚠️ 它**不**进下面的循环 —— 进了就是零新增流量铁律的反面（多一个 LDAP 请求）。
_DOMAIN_QUERY_KINDS: frozenset = frozenset({"domain"})

_DEFAULT_QUERIES: Tuple[Tuple[str, str, List[str]], ...] = (
    (
        "users",
        "(&(objectCategory=person)(objectClass=user))",
        ["distinguishedName", "sAMAccountName", "userAccountControl", "adminCount",
         "servicePrincipalName", "pwdLastSet", "sIDHistory",
         "msDS-SupportedEncryptionTypes", "lastLogonTimestamp"],
    ),
    ("groups", "(objectClass=group)", ["distinguishedName", "cn", "member"]),
    (
        "computers",
        "(objectClass=computer)",
        [
            "distinguishedName", "dNSHostName", "operatingSystem", "operatingSystemVersion",
            "userAccountControl", "servicePrincipalName", "sAMAccountName",
            "ms-Mcs-AdmPwd", "msLAPS-Password", "msDS-GroupMSAMembership",
            "objectClass",
        ],
    ),
    ("trusts", "(objectClass=trustedDomain)", ["distinguishedName", "trustPartner"]),
    (
        "domain",
        "(objectClass=domainDNS)",
        [
            "distinguishedName", "lockoutThreshold", "lockoutDuration",
            "minPwdLength", "maxPwdAge", "ms-DS-MachineAccountQuota",
        ],
    ),
)


def _parse_authority(entry: Any) -> Tuple[str, Optional[int]]:
    """把授权条目解析成 `(host, port)`。

    同时接受裸主机名（`dc.corp.local` / `dc.corp.local:636`）与完整 URL
    （`ldap://dc.corp.local:636/`）—— 调度层两种都会传。
    解析不出 host ⇒ 返回 `("", None)`，调用方据此跳过（不匹配而非报错）。
    """
    raw = str(entry or "").strip()
    if not raw:
        return "", None
    if "://" not in raw:
        raw = "ldap://" + raw
    try:
        parsed = urlparse(raw)
        host = (parsed.hostname or "").lower().lstrip("*.")
        port = parsed.port
    except Exception:  # noqa: BLE001 - Skip bad entries, does not affect other authorized entries
        return "", None
    return host, port


def _resolve_target(target: Any, default_port: Any = _LDAP_PORT) -> Tuple[str, int]:
    """把调度层给的 `target` 归一成 LDAP 端点 `(host, port)`。

    ⚠️ 为什么必须有这一步（实测缺陷）：调度器 `_execute_global_scan` 传下来的是
    **扫描目标**（如 `https://dc.corp.local/`），而本引擎需要的是 **LDAP 端点**。
    归一之前 `scan` 把整串 target 当作 host 用，于是拼出
    `ldap://ldap://127.0.0.1:389/:389/` 这种**永远被 fail-closed 拒绝**的垃圾
    （实测出处：探针 `_runtime_cache/verify/_probe_dispatcher_authorities.py`
    报 `refusing ldap://ldap://127.0.0.1:389/:389/: target is outside the ALLOWED_SCOPE ceiling`）
    ⇒ 引擎"注册了、被调度了、也拿到授权了"，却 100% 零产出 =
    本项目头号缺陷族「注册 ≠ 接线」的又一形态。

    端口策略（**只沿用与 LDAP 有关的显式端口**）：
      - 目标是裸主机名 / `host:port`（无 scheme）⇒ 视为 LDAP 端点，沿用其显式端口；
      - 目标是 `ldap://` / `ldaps://` ⇒ 沿用其显式端口，否则用 `default_port`；
      - 目标是 `http(s)://` / `ws(s)://` ⇒ 其端口与 LDAP **无关**，一律用 `default_port`
        （正是这一步让"Web 扫描目标"能正确落到 389）。
        ⚠️ 端口比对本身沿用 `_authority_allows` 的既有口径：**只在两侧都显式给出时才比对**
        ⇒ `https://host/` 这种无显式端口的授权条目不会误拒 `host:389`。

    ⚠️ 已知能力边界（**不在本函数伪造**）：连接层是
    `ldap3.Server(host, port=port, ...)`，**没有 `use_ssl`** ⇒ 本引擎实际只做**明文 LDAP**。
    给出 `ldaps://host:636` 时端口会被如实沿用（授权判定按 636），连接会在 636 上按明文
    尝试并失败，留下可见 warning —— 这比"假装支持 LDAPS"诚实。

    解析不出 host ⇒ 返回 `("", default_port)`，调用方 `_authorize` 会以
    `empty target host` **fail-closed** 拒绝（不因解析失败而放行）。
    """
    try:
        fallback = int(default_port)
    except (TypeError, ValueError):
        fallback = _LDAP_PORT
    if fallback <= 0:
        fallback = _LDAP_PORT

    raw = str(target or "").strip()
    if not raw:
        return "", fallback

    if "://" not in raw:
        host, port = _parse_authority(raw)
        return host, (int(port) if port else fallback)

    try:
        parsed = urlparse(raw)
    except Exception:  # noqa: BLE001 - Do not guess or allow bad targets
        return "", fallback
    host = (parsed.hostname or "").lower()
    if not host:
        return "", fallback
    scheme = (parsed.scheme or "").lower()
    if scheme in ("ldap", "ldaps") and parsed.port:
        return host, int(parsed.port)
    return host, fallback


def _optional_int(value: Any) -> Optional[int]:
    """属性值 → int；**取不到就 None**（不是 0）。

    ⚠️ 这条区别是"缺属性不得当成命中"的实现基础：`lockoutThreshold` 缺失必须
    得到 None，否则"读不到"会被下游判成"永不锁定"。
    """
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _present(value: Any) -> bool:
    """属性是否真的有内容（ldap3 对不存在/空属性会给 None / 空列表 / 空串）。"""
    if isinstance(value, (list, tuple)):
        return any(_present(item) for item in value)
    return value is not None and value != "" and value != b""


def _domain_query(queries: Optional[Iterable[Tuple[str, str, List[str]]]] = None):
    """取 domain 查询三元组（**唯一声明点**在 `_DEFAULT_QUERIES`）。

    ⚠️ 找不到就抛 `LookupError`：静默退回一个只有配额属性的查询，
       等于把口令策略判定悄悄做没了（声明≠生效的经典形态）。
    """
    for pool in (queries, _DEFAULT_QUERIES):
        for query in pool or ():
            if query[0] in _DOMAIN_QUERY_KINDS:
                return query
    raise LookupError("_DEFAULT_QUERIES 里没有声明 domain 查询")


class ADEnumEngine(BaseEngine):
    name = "ad_enum"
    description = "Guarded, read-only LDAP Active Directory and optional SMB enumeration"
    danger = "guarded"
    priority_params: List[str] = []
    max_payloads = 0

    def __init__(self, *args, ldap_factory=None, smb_factory=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.ldap_factory = ldap_factory
        self.smb_factory = smb_factory

    async def check(self, url, param, normal_resp, parsed_query, session, **kwargs):
        return None

    @staticmethod
    def _target_url(host: str, port: int) -> str:
        return f"ldap://{host}:{port}/"

    @staticmethod
    def _authority_allows(url: str, authorities: Optional[Iterable[str]]) -> bool:
        """url 是否命中**某个显式授权目标**（自身 / 子域；端口须一致）。

        ⚠️ 与 `url_in_scope` 的关键差别：**没有回环豁免**。
        回环豁免在"上界"检查里是合理的（本地靶场），但拿来当授权就是把
        `127.0.0.1` 变成万能通行证。

        ⚠️ 端口口径：只在**两侧都显式给出**时才比对（授权条目常只写主机名，
        此时不因端口拒绝，避免误拒）。
        """
        try:
            parsed = urlparse(str(url or ""))
            host = (parsed.hostname or "").lower()
        except Exception:  # noqa: BLE001
            return False
        if not host:
            return False
        for entry in authorities or ():
            auth_host, auth_port = _parse_authority(entry)
            if not auth_host:
                continue
            if not (host == auth_host or host.endswith("." + auth_host)):
                continue
            if parsed.port is not None and auth_port is not None and parsed.port != auth_port:
                continue
            return True
        return False

    def _authorize(self, host: str, port: int, authorities: Optional[Iterable[str]]) -> Tuple[bool, str]:
        """授权 = 上界 ∧ 显式目标。任一步失败即 fail-closed。"""
        if not str(host or "").strip():
            # While `url_in_scope` returns True for empty host (fail-open) ⇒ Must intercept it first.
            reason = "empty target host"
            logger.warning("[ADEnum] refusing empty target: %s", reason)
            return False, reason
        target = self._target_url(host, port)
        if not authorities:
            reason = "explicit authorities are required"
            logger.warning("[ADEnum] refusing %s: %s", target, reason)
            return False, reason
        try:
            # Boundaries: Must not exceed ALLOWED_SCOPE (not effective if not configured, but still requires explicit target)
            entries = parse_scope()
            if entries and not url_in_scope(target, entries):
                reason = "target is outside the ALLOWED_SCOPE ceiling"
                logger.warning("[ADEnum] refusing %s: %s", target, reason)
                return False, reason
            # Authorization: Must hit explicit target (no loop exemption here)
            if not self._authority_allows(target, authorities):
                reason = "target is not among the explicitly authorized targets"
                logger.warning("[ADEnum] refusing %s: %s", target, reason)
                return False, reason
        except Exception as exc:  # noqa: BLE001 - Validation exceptions must fail and close
            reason = f"scope check failed closed: {exc}"
            logger.warning("[ADEnum] refusing %s: %s", target, reason)
            return False, reason
        return True, "authorized"

    @staticmethod
    def _finding(
        host: str,
        port: int,
        dn: str,
        kind: str,
        reason: str,
        *,
        scheme: str = "ldap",
        **extra: Any,
    ) -> Dict[str, Any]:
        quoted = quote(str(dn), safe="=, ")
        return {
            "url": f"{scheme}://{host}:{port}/{quoted}",
            "method": kind,
            "type": "active_directory",
            "parameter": dn,
            "description": reason,
            **extra,
        }

    @staticmethod
    def _entry_dict(entry: Any) -> Dict[str, Any]:
        data = getattr(entry, "entry_attributes_as_dict", None)
        return data if isinstance(data, dict) else {}

    @staticmethod
    def _first_value(data: Dict[str, Any], key: str) -> Any:
        value = data.get(key)
        if isinstance(value, (list, tuple)):
            return value[0] if value else None
        return value

    @staticmethod
    def _uac_of(data: Dict[str, Any]) -> int:
        raw = ADEnumEngine._first_value(data, "userAccountControl")
        try:
            return int(raw or 0)
        except (TypeError, ValueError):
            return 0

    def _entry_finding(self, host, port, kind, data) -> Optional[Dict[str, Any]]:
        """单个目录条目 → finding；无风险信号返回 None（不是错误，不必告警）。"""
        dn = str(data.get("distinguishedName") or "")
        if not dn:
            return None
        if kind == "users":
            reasons = []
            uac = self._uac_of(data)
            if uac & _UAC_ACCOUNTDISABLE:
                reasons.append("account disabled")
            if uac & _UAC_DONT_REQ_PREAUTH:
                reasons.append("DONT_REQ_PREAUTH / AS-REP roastable")
            if uac & _UAC_PASSWD_NOTREQD:
                reasons.append("PASSWD_NOTREQD / 密码可为空")
            if uac & _UAC_DONT_EXPIRE_PASSWORD:
                reasons.append("DONT_EXPIRE_PASSWORD / 密码永不过期")
            if uac & _UAC_ENCRYPTED_TEXT_PWD_ALLOWED:
                reasons.append("ENCRYPTED_TEXT_PWD_ALLOWED / 允许可逆加密存储密码")
            if (uac & _UAC_TRUSTED_FOR_DELEGATION) and not (uac & _UAC_NOT_DELEGATED):
                reasons.append("TRUSTED_FOR_DELEGATION / 可被委派（可被用于提权）")
            if uac & _UAC_PASSWD_CANT_CHANGE:
                reasons.append("PASSWD_CANT_CHANGE / 用户不能改密码")
            if data.get("servicePrincipalName"):
                reasons.append("service principal present / Kerberoastable")
            if data.get("adminCount"):
                reasons.append("adminCount set")
        elif kind == "groups":
            reasons = (
                ["privileged group"]
                if str(self._first_value(data, "cn") or "").lower()
                in {"domain admins", "enterprise admins", "administrators"}
                else []
            )
        elif kind == "computers":
            reasons = []
            os_name = self._first_value(data, "operatingSystem")
            if os_name:
                reasons.append(f"OS: {os_name}")
            uac = self._uac_of(data)
            if (uac & _UAC_TRUSTED_FOR_DELEGATION) and not (uac & _UAC_NOT_DELEGATED):
                reasons.append("TRUSTED_FOR_DELEGATION / 无约束委派（可转储他方 TGT）")
            if (uac & _UAC_TRUSTED_TO_AUTH_FOR_DELEGATION) and (uac & _UAC_TRUSTED_FOR_DELEGATION):
                reasons.append("协议转换 + 委派 / 可冒充任意用户")
        elif kind == "trusts":
            reasons = ["domain trust readable"]
        else:
            reasons = []
        if not reasons:
            return None
        return self._finding(host, port, dn, f"LDAP-{kind.upper()}", "; ".join(reasons), attributes=data)

    @staticmethod
    def _collect_principal(
        kind: str,
        data: Dict[str, Any],
        principals: List[Dict[str, Any]],
        group_members: Dict[str, List[str]],
        requested: Iterable[str] = (),
    ) -> None:
        """把一个目录条目摊平成攻击路径分析需要的**事实**（全是内存里的字典运算）。

        ⚠️ 本方法**只读**：不发请求、不改 `data`、不产出 finding。

        ⚠️ 三态口径（缺属性不得当成命中）：
          * 键存在且非空 ⇒ 具体值（例如 sIDHistory 的条数）；
          * 键存在但为空 ⇒ 明确的"没有"（0 条 / 没有 LAPS）；
          * 键不存在，或该项**根本没请求** ⇒ None = 未知，下游不判定。
        `requested` 就是这条查询真正请求过的属性名，用来区分后两种情形 ——
        少了它，LAPS 的"没请求"会被读成"没部署"（对每台机器误报）。
        """
        dn = str(data.get("distinguishedName") or "")
        if not dn:
            return
        if kind == "groups":
            name = str(ADEnumEngine._first_value(data, "cn") or "")
            raw = data.get("member")
            if isinstance(raw, (list, tuple)):
                group_members[name] = [str(m) for m in raw if str(m or "").strip()]
            elif raw:
                group_members[name] = [str(raw)]
            return
        if kind not in ("users", "computers"):
            return

        requested_names = {str(attr) for attr in requested or ()}
        uac = ADEnumEngine._uac_of(data)

        # sIDHistory：None=未知；0=明确没有；>0=有历史 SID。
        sid_raw = data.get("sIDHistory")
        if isinstance(sid_raw, (list, tuple)):
            sid_history: Optional[int] = sum(1 for item in sid_raw if _present(item))
        elif "sIDHistory" in data:
            sid_history = 1 if _present(sid_raw) else 0
        else:
            sid_history = None

        # LAPS：只有两项属性**都请求过**才谈得上"没有 LAPS"。
        laps: Optional[bool] = None
        if all(attr in requested_names for attr in _LAPS_ATTRIBUTES):
            laps = any(_present(data.get(attr)) for attr in _LAPS_ATTRIBUTES)

        os_raw = ADEnumEngine._first_value(data, "operatingSystem")
        os_name = str(os_raw).strip() if os_raw else ""

        object_class = data.get("objectClass")
        if isinstance(object_class, (list, tuple)):
            class_list = [str(item) for item in object_class if item]
        elif object_class:
            class_list = [str(object_class)]
        else:
            class_list = []

        principals.append(
            {
                "dn": dn,
                "sam": str(ADEnumEngine._first_value(data, "sAMAccountName") or ""),
                "kind": "computer" if kind == "computers" else "user",
                "uac": uac,
                "spn": bool(data.get("servicePrincipalName")),
                "admin_count": ADEnumEngine._first_value(data, "adminCount") or 0,
                "sid_history": sid_history,
                "pwd_last_set": _optional_int(
                    ADEnumEngine._first_value(data, "pwdLastSet")
                ),
                "enc_types": _optional_int(
                    ADEnumEngine._first_value(data, "msDS-SupportedEncryptionTypes")
                ),
                "last_logon": _optional_int(
                    ADEnumEngine._first_value(data, "lastLogonTimestamp")
                ),
                "laps": laps,
                "os": os_name or None,
                "is_dc": bool(uac & _UAC_SERVER_TRUST_ACCOUNT)
                or "ou=domain controllers" in dn.lower(),
                "gmsa": any(
                    item.strip().lower() == "msds-groupmanagedserviceaccount"
                    for item in class_list
                ),
                "gmsa_membership": data.get("msDS-GroupMSAMembership"),
            }
        )

    async def _query_domain_object(
        self, conn, host, port, naming, delay, page_size, query=None
    ) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
        """在**同一次** search 里取回域对象的配额与口令策略。

        ⚠️ 这里只能有**一次** `conn.search(...)`：domain 的策略属性与
        `ms-DS-MachineAccountQuota` 合并成同一个请求，这正是本单"零新增网络流量"
        的落点 —— 一次 scan 的 search 次数必须与改动前一致
        （守卫 `tests/test_ad_enum_guard.py::test_search_call_count_unchanged`）。
        把 domain 查询塞进 `_DEFAULT_QUERIES` 的循环里就是多发一个 LDAP 请求。

        ⚠️ 原实现只看 `conn` 有没有 `extend` 属性就报 "machine account quota was queried"
        ——**一个包都没发**。现在要么真查，要么不报。

        Returns:
            `(quota_finding, domain_facts)`：
              * `quota_finding`：只有真的读到 `ms-DS-MachineAccountQuota` 才有值
                （读不到 = None ⇒ 绝不编造 finding）；
              * `domain_facts`：`lockoutThreshold` / `lockoutDuration` /
                `minPwdLength` / `maxPwdAge` 的**原值**，属性缺失就不放键 ——
                下游据"键不存在"判定为**未知**（不判定，而不是当成 0）。
        """
        _, flt, attrs = query or _domain_query()
        await asyncio.sleep(delay)
        conn.search(naming, flt, attributes=list(attrs), paged_size=page_size)
        quota_finding: Optional[Dict[str, Any]] = None
        facts: Dict[str, Any] = {"dn": naming}
        policy_fields = (
            ("lockoutThreshold", "lockout_threshold"),
            ("lockoutDuration", "lockout_duration"),
            ("minPwdLength", "min_pwd_length"),
            ("maxPwdAge", "max_pwd_age"),
        )
        for entry in getattr(conn, "entries", None) or []:
            data = self._entry_dict(entry)
            dn = str(self._first_value(data, "distinguishedName") or "")
            if dn:
                facts["dn"] = dn
            for attribute, key in policy_fields:
                value = self._first_value(data, attribute)
                if value in (None, ""):
                    continue
                facts[key] = value
            value = self._first_value(data, "ms-DS-MachineAccountQuota")
            if quota_finding is None and value not in (None, ""):
                quota_finding = self._finding(
                    host, port, naming, "LDAP-MACHINE-ACCOUNT-QUOTA",
                    f"ms-DS-MachineAccountQuota={value}", quota=str(value),
                )
        return quota_finding, facts

    async def _ldap_findings(self, host, port, authorities, kwargs) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        principals: List[Dict[str, Any]] = []
        group_members: Dict[str, List[str]] = {}
        delay = max(0.0, float(kwargs.get("query_delay", 0.05)))
        page_size = min(1000, max(1, int(kwargs.get("page_size", 200))))
        timeout = max(1, int(kwargs.get("timeout", 10)))
        try:
            if self.ldap_factory is None:
                ldap3 = importlib.import_module("ldap3")
                server = ldap3.Server(host, port=port, connect_timeout=timeout, get_info=ldap3.ALL)
                conn = ldap3.Connection(server, auto_bind=False, receive_timeout=timeout)
            else:
                conn = self.ldap_factory(host, port, timeout)
            try:
                if not conn.bind():
                    logger.warning(
                        "[ADEnum] LDAP anonymous bind failed for %s; LDAP enumeration unavailable", host
                    )
                    return findings
                server_obj = getattr(conn, "server", None)
                base = getattr(server_obj, "info", None)
                naming = None
                if base is not None:
                    other = getattr(base, "other", None) or {}
                    values = other.get("defaultNamingContext") or []
                    naming = values[0] if values else None
                if not naming:
                    logger.warning(
                        "[ADEnum] LDAP rootDSE for %s exposed no defaultNamingContext; "
                        "directory enumeration unavailable", host,
                    )
                    return findings
                findings.append(
                    self._finding(
                        host, port, naming, "LDAP-ROOTDSE",
                        "domain naming context is readable", naming_context=naming,
                    )
                )
                queries = kwargs.get("queries") or list(_DEFAULT_QUERIES)
                for kind, flt, attrs in queries:
                    if kind in _DOMAIN_QUERY_KINDS:
                        # 零新增流量：domain 的策略属性与 ms-DS-MachineAccountQuota
                        # 由 `_query_domain_object()` 的**同一次** search 取回。
                        continue
                    await asyncio.sleep(delay)
                    try:
                        conn.search(naming, flt, attributes=attrs, paged_size=page_size)
                    except Exception as exc:  # noqa: BLE001 - Single query failure does not affect other queries
                        logger.warning(
                            "[ADEnum] LDAP %s query failed for %s; capability unavailable: %s",
                            kind, host, exc,
                        )
                        continue
                    for entry in getattr(conn, "entries", None) or []:
                        try:
                            entry_data = self._entry_dict(entry)
                            self._collect_principal(
                                kind, entry_data, principals, group_members, attrs
                            )
                            finding = self._entry_finding(host, port, kind, entry_data)
                        except Exception as exc:  # noqa: BLE001
                            logger.warning(
                                "[ADEnum] LDAP %s entry skipped for %s: %s", kind, host, exc
                            )
                            continue
                        if finding is not None:
                            findings.append(finding)
                # domain 对象的策略属性必须先拿到 —— 它是攻击路径判定的输入之一；
                # 与配额共用**同一次** search（零新增流量）。
                domain_facts: Optional[Dict[str, Any]] = None
                quota: Optional[Dict[str, Any]] = None
                try:
                    quota, domain_facts = await self._query_domain_object(
                        conn, host, port, naming, delay, page_size, _domain_query(queries)
                    )
                except Exception as exc:  # noqa: BLE001 - capability, failure only degrades, not silent
                    logger.warning(
                        "[ADEnum] LDAP machine-account-quota/domain-policy query failed "
                        "for %s; capability unavailable: %s", host, exc,
                    )
                    quota, domain_facts = None, None
                if quota is not None:
                    findings.append(quota)
                # 缺属性 ⇒ 不判定，但必须留一条可查的痕迹（"没取到"≠"没问题"）。
                try:
                    missing = missing_attribute_report(principals, domain_facts)
                except Exception as exc:  # noqa: BLE001 - report failure must not break scanning
                    missing = []
                    logger.debug(
                        "[ADEnum] missing-attribute report failed for %s: %s", host, exc
                    )
                if missing:
                    logger.debug(
                        "[ADEnum] AD 路径判定跳过（属性缺失）：%s", "；".join(missing)
                    )
                try:
                    for path in analyze_ad_attack_paths(
                        principals, group_members, domain_facts, time.time()
                    ):
                        findings.append(
                            self._finding(
                                host, port, path["dn"], path["method"], path["description"],
                                title=path["title"],
                                severity=path["severity"],
                                confidence=path["confidence"],
                                evidence=path["evidence"],
                                recommendation=path["recommendation"],
                                attack_path=path["attack_path"],
                            )
                        )
                except Exception as exc:  # noqa: BLE001 - Analysis failure only degrades, not silent
                    logger.warning(
                        "[ADEnum] attack-path analysis failed for %s; "
                        "path findings unavailable: %s", host, exc,
                    )
            finally:
                try:
                    conn.unbind()
                except Exception as exc:  # noqa: BLE001
                    logger.warning("[ADEnum] LDAP unbind failed for %s: %s", host, exc)
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "[ADEnum] LDAP connection failed for %s; LDAP enumeration unavailable: %s", host, exc
            )
        return findings

    async def _smb_findings(self, host, kwargs) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        timeout = max(1, int(kwargs.get("timeout", 10)))
        try:
            factory = self.smb_factory
            if factory is None:
                smb = importlib.import_module("impacket.smbconnection")
                factory = smb.SMBConnection
            conn = factory(host, host, sess_port=_SMB_PORT, timeout=timeout)
            try:
                conn.login("", "")
                shares = conn.listShares()
                # Identity and deduplication key both corrupted ⇒ Must report the real scheme and port.
                findings.append(
                    self._finding(
                        host, _SMB_PORT, host, "SMB-NULL-SESSION",
                        "SMB null session accepted", scheme="smb",
                        shares=[str(s) for s in shares],
                    )
                )
            finally:
                conn.close()
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "[ADEnum] SMB enumeration failed for %s; SMB capability unavailable: %s", host, exc
            )
        return findings

    async def scan(self, target: str, session=None, authorities=None, **kwargs) -> List[Dict[str, Any]]:
        host, port = _resolve_target(target, kwargs.get("port", _LDAP_PORT))
        allowed, reason = self._authorize(host, port, authorities)
        if not allowed:
            logger.debug("[ADEnum] not authorized for %r: %s", host, reason)
            # "Capability exists but authorization not obtained" ⇒ Must be visible in the compliance report,
            # Otherwise, "not scanned" and "not authorized" look identical in the ledger (top defect group in this project:)
            try:
                from vulnclaw.core.coverage import get_coverage_ledger

                get_coverage_ledger(target=str(target)).record_blocked(
                    asset=str(target), engine=self.name, reason=reason
                )
            except Exception:  # noqa: BLE001 - Ledger unavailability must not affect the main scanning process
                logger.debug("[ADEnum] coverage ledger unavailable", exc_info=True)
            return []
        findings = await self._ldap_findings(host, port, authorities, kwargs)
        if kwargs.get("smb", False):
            findings.extend(await self._smb_findings(host, kwargs))
        return findings
