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
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import quote, urlparse

from vulnclaw.core.http_client import parse_scope, url_in_scope
from vulnclaw.core.logger import logger
from vulnclaw.engines.ad_attack_path import analyze_ad_attack_paths
from vulnclaw.engines.base import BaseEngine

__all__ = ["ADEnumEngine"]

_LDAP_PORT = 389
_SMB_PORT = 445
# `userAccountControl` 位标志（`_DEFAULT_QUERIES` 里已经在查这个属性 ⇒ 判定这些位**零额外流量**）。
# 只读取目录里已有的属性值并按位判定，不请求票据、不做任何认证尝试。
_UAC_ACCOUNTDISABLE = 0x00000002
_UAC_PASSWD_NOTREQD = 0x00000020
_UAC_PASSWD_CANT_CHANGE = 0x00000040
_UAC_ENCRYPTED_TEXT_PWD_ALLOWED = 0x00000080
_UAC_DONT_EXPIRE_PASSWORD = 0x00010000
_UAC_TRUSTED_FOR_DELEGATION = 0x00080000
# 2026-10-11：NOT_DELEGATED 由"备查"转正 —— 它与 TRUSTED_FOR_DELEGATION **同时置位**
# 表示"该主体被明确标记为不可委派"（常见加固手段）。不判它就会把加固过的主机报成
# "无约束委派" ⇒ 误报。判定口径：TRUSTED_FOR_DELEGATION 且**非** NOT_DELEGATED。
_UAC_NOT_DELEGATED = 0x00100000
# 备查（未判定）：USE_DES_KEY_ONLY=0x00200000、PASSWORD_EXPIRED=0x00800000
_UAC_DONT_REQ_PREAUTH = 0x00400000
# 2026-10-11：协议转换位。⚠️ 它**单独置位是正常配置**（约束委派），
# 只有与 TRUSTED_FOR_DELEGATION 同时置位才是"可冒充任意用户"的高危组合。
# 单独置位**不报**（见 §5.1 的反向对照）。
_UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x01000000
_DEFAULT_QUERIES: Tuple[Tuple[str, str, List[str]], ...] = (
    (
        "users",
        "(&(objectCategory=person)(objectClass=user))",
        ["distinguishedName", "sAMAccountName", "userAccountControl", "adminCount",
         "servicePrincipalName", "pwdLastSet"],
    ),
    ("groups", "(objectClass=group)", ["distinguishedName", "cn", "member"]),
    (
        "computers",
        "(objectClass=computer)",
        [
            "distinguishedName", "dNSHostName", "operatingSystem", "operatingSystemVersion",
            # 2026-10-11：补全。此前**不取** userAccountControl ⇒ 计算机账户的
            # 委派位（TRUSTED_FOR_DELEGATION / TRUSTED_TO_AUTH_FOR_DELEGATION）
            # 永远取不回来，而真实域里无约束委派主要配在**计算机**上
            # ⇒ "无约束委派识别"这项能力此前是**声明有、实际零**。
            # ⚠️ 只加 attributes，不动 filter / paged_size / 查询条数 ⇒ 零新增请求。
            "userAccountControl", "servicePrincipalName", "sAMAccountName",
        ],
    ),
    ("trusts", "(objectClass=trustedDomain)", ["distinguishedName", "trustPartner"]),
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
    except Exception:  # noqa: BLE001 - 坏条目跳过，不影响其余授权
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
    except Exception:  # noqa: BLE001 - 坏目标既不猜也不放行
        return "", fallback
    host = (parsed.hostname or "").lower()
    if not host:
        return "", fallback
    scheme = (parsed.scheme or "").lower()
    if scheme in ("ldap", "ldaps") and parsed.port:
        return host, int(parsed.port)
    return host, fallback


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
            # 空 target 会拼出 `ldap://:389/`，其 hostname 为 None，
            # 而 `url_in_scope` 对空 host 返回 True（fail-open）⇒ 必须自己先拦。
            reason = "empty target host"
            logger.warning("[ADEnum] refusing empty target: %s", reason)
            return False, reason
        target = self._target_url(host, port)
        if not authorities:
            reason = "explicit authorities are required"
            logger.warning("[ADEnum] refusing %s: %s", target, reason)
            return False, reason
        try:
            # ① 上界：不得越出 ALLOWED_SCOPE（未配置时不生效，但 ② 仍要求显式目标）
            entries = parse_scope()
            if entries and not url_in_scope(target, entries):
                reason = "target is outside the ALLOWED_SCOPE ceiling"
                logger.warning("[ADEnum] refusing %s: %s", target, reason)
                return False, reason
            # ② 授权：必须命中显式目标（此处无回环豁免）
            if not self._authority_allows(target, authorities):
                reason = "target is not among the explicitly authorized targets"
                logger.warning("[ADEnum] refusing %s: %s", target, reason)
                return False, reason
        except Exception as exc:  # noqa: BLE001 - 校验异常必须失败关闭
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
        # ⚠️ 原实现把 `quote(dn, safe="=, ")` 写在 f-string 的替换字段里并转义了引号，
        #    而 Python **不允许** f-string 替换字段内出现反斜杠 ⇒ SyntaxError。
        #    先算好再拼，既合法又可读。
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
            # 2026-10-11：此前这里**只报操作系统名**，完全不判委派位 ——
            # 而真实域里无约束委派主要配在计算机上（见 R1 的属性补全）。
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
    ) -> None:
        """把一个目录条目摊平成攻击路径分析需要的**事实**（全是内存里的字典运算）。

        ⚠️ 本方法**只读**：不发请求、不改 `data`、不产出 finding。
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
        principals.append(
            {
                "dn": dn,
                "sam": str(ADEnumEngine._first_value(data, "sAMAccountName") or ""),
                "kind": "computer" if kind == "computers" else "user",
                "uac": ADEnumEngine._uac_of(data),
                "spn": bool(data.get("servicePrincipalName")),
                "admin_count": ADEnumEngine._first_value(data, "adminCount") or 0,
            }
        )

    async def _query_machine_account_quota(self, conn, host, port, naming, delay, page_size):
        """真的去查 `ms-DS-MachineAccountQuota`，查到才报。

        ⚠️ 原实现只看 `conn` 有没有 `extend` 属性，**一个包都没发**，
        却报 description="machine account quota was queried" —— 声明≠现实，
        正是本项目在打击的缺陷族。要么真查，要么不报。
        """
        await asyncio.sleep(delay)
        conn.search(
            naming,
            "(objectClass=domainDNS)",
            attributes=["ms-DS-MachineAccountQuota"],
            paged_size=page_size,
        )
        for entry in getattr(conn, "entries", None) or []:
            data = self._entry_dict(entry)
            value = self._first_value(data, "ms-DS-MachineAccountQuota")
            if value in (None, ""):
                continue
            return self._finding(
                host, port, naming, "LDAP-MACHINE-ACCOUNT-QUOTA",
                f"ms-DS-MachineAccountQuota={value}", quota=str(value),
            )
        return None

    async def _ldap_findings(self, host, port, authorities, kwargs) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        # 2026-10-11：跨查询关联用的中间数据（只存在内存里，不落盘、不外发）。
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
                    # 原实现在这里静默变成"什么都不做"：没有任何 finding、也没有 warning。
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
                    await asyncio.sleep(delay)
                    try:
                        conn.search(naming, flt, attributes=attrs, paged_size=page_size)
                    except Exception as exc:  # noqa: BLE001 - 单条查询失败不影响其余查询
                        logger.warning(
                            "[ADEnum] LDAP %s query failed for %s; capability unavailable: %s",
                            kind, host, exc,
                        )
                        continue
                    # ⚠️ 逐条目容错（原实现把 except 包住整个 for ⇒ 一个坏条目废掉该查询余下全部）
                    for entry in getattr(conn, "entries", None) or []:
                        try:
                            entry_data = self._entry_dict(entry)
                            self._collect_principal(kind, entry_data, principals, group_members)
                            finding = self._entry_finding(host, port, kind, entry_data)
                        except Exception as exc:  # noqa: BLE001
                            logger.warning(
                                "[ADEnum] LDAP %s entry skipped for %s: %s", kind, host, exc
                            )
                            continue
                        if finding is not None:
                            findings.append(finding)
                # 2026-10-11：攻击路径分析（纯计算，零网络）。
                try:
                    for path in analyze_ad_attack_paths(principals, group_members):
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
                except Exception as exc:  # noqa: BLE001 - 分析失败只降级，不静默
                    logger.warning(
                        "[ADEnum] attack-path analysis failed for %s; "
                        "path findings unavailable: %s", host, exc,
                    )
                try:
                    quota = await self._query_machine_account_quota(
                        conn, host, port, naming, delay, page_size
                    )
                except Exception as exc:  # noqa: BLE001 - 附加能力，失败只降级不静默
                    logger.warning(
                        "[ADEnum] LDAP machine-account-quota query failed for %s; "
                        "capability unavailable: %s", host, exc,
                    )
                    quota = None
                if quota is not None:
                    findings.append(quota)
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
                # ⚠️ 原实现用 `_finding(host, port, ...)`（port 是 LDAP 的 389），
                #    URL 于是变成 `ldap://host:389/host` —— 实际走的是 445/SMB。
                #    身份与去重键都失真 ⇒ 必须报真实 scheme 与端口。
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
        # 归一：调度层给的是**扫描目标**（URL），本引擎要的是 **LDAP 端点**。
        # 不做这一步就会拼出 `ldap://https://host/:389/` 并被自己 fail-closed 拒掉（见 _resolve_target）。
        host, port = _resolve_target(target, kwargs.get("port", _LDAP_PORT))
        allowed, reason = self._authorize(host, port, authorities)
        if not allowed:
            logger.debug("[ADEnum] not authorized for %r: %s", host, reason)
            # 2026-10-11：未授权 = **BLOCKED**（不是 SKIPPED）。
            # 语义差别很重要：SKIPPED = "本目标不适用该能力"；BLOCKED =
            # "能力存在、但本次没拿到授权" ⇒ 合规报告里必须能看出后者，
            # 否则"没扫"与"没授权"在账本里长得一模一样（本项目的头号缺陷族：
            # 静默 + 计数与事实不符）。
            try:
                from vulnclaw.core.coverage import get_coverage_ledger

                get_coverage_ledger(target=str(target)).record_blocked(
                    asset=str(target), engine=self.name, reason=reason
                )
            except Exception:  # noqa: BLE001 - 账本不可用不得影响扫描主流程
                logger.debug("[ADEnum] coverage ledger unavailable", exc_info=True)
            return []
        findings = await self._ldap_findings(host, port, authorities, kwargs)
        if kwargs.get("smb", False):
            findings.extend(await self._smb_findings(host, kwargs))
        return findings
