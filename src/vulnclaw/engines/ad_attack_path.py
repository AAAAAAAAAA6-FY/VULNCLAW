"""AD 只读攻击路径分析（纯计算，零网络）。

⛔ 本模块**不发任何网络请求、不做任何认证**，也不导入 `socket` / `requests` /
   `httpx` / `ldap3` / `impacket` / `subprocess`。它的全部输入是
   `ADEnumEngine` 已经在内存里的目录条目，全部输出是 finding 字典。

这是本单能在**零新增流量**的前提下补上 AS-REP-roastable / Kerberoastable /
无约束委派 判定的原因：判据所需的属性在同一次 LDAP search 里就能取回
（见 `ad_enum_engine._DEFAULT_QUERIES`）。

⚠️ 两处 UAC 位值的漂移由守卫钉死：
   `tests/test_ad_enum_guard.py::test_path_uac_bits_match_engine`
"""
from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence

__all__ = [
    "UAC_ACCOUNTDISABLE",
    "UAC_TRUSTED_FOR_DELEGATION",
    "UAC_NOT_DELEGATED",
    "UAC_DONT_REQ_PREAUTH",
    "UAC_TRUSTED_TO_AUTH_FOR_DELEGATION",
    "UAC_SERVER_TRUST_ACCOUNT",
    "PRIVILEGED_GROUPS",
    "PATH_METHODS",
    "KRBTGT_STALE_DAYS",
    "LAPS_ATTRIBUTES",
    "FILETIME_EPOCH_OFFSET_SECONDS",
    "FILETIME_TICKS_PER_SECOND",
    "analyze_ad_attack_paths",
    "missing_attribute_report",
]

# Drift risk is eliminated by the guard test `test_path_uac_bits_match_engine`.
UAC_ACCOUNTDISABLE = 0x00000002
UAC_TRUSTED_FOR_DELEGATION = 0x00080000
UAC_NOT_DELEGATED = 0x00100000
UAC_DONT_REQ_PREAUTH = 0x00400000
UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x01000000
#: SERVER_TRUST_ACCOUNT：域控（DC）的机器账户标志位。
UAC_SERVER_TRUST_ACCOUNT = 0x00002000

PRIVILEGED_GROUPS = frozenset({"domain admins", "enterprise admins", "administrators"})

#: krbtgt 口令超过该天数即视为陈旧（Golden Ticket 缓解的前提条件）。
KRBTGT_STALE_DAYS = 180

#: 判断"这台机器有没有 LAPS"的**仅有**两项属性（旧版 LAPS / Windows LAPS）。
LAPS_ATTRIBUTES = ("ms-Mcs-AdmPwd", "msLAPS-Password")

#: `pwdLastSet` 是 FILETIME：100ns 一个 tick，基准 1601-01-01。
FILETIME_TICKS_PER_SECOND = 10_000_000
#: 1601-01-01 → 1970-01-01 的秒数（换算 Unix 时间要减掉它，漏了就全判成"陈旧"）。
FILETIME_EPOCH_OFFSET_SECONDS = 11644473600
#: FILETIME 的"永不"哨兵值——不可当真时间换算。
FILETIME_NEVER = 0x7FFFFFFFFFFFFFFF
#: 本模块只 import typing：时间换算全部用算术，不引入 time/datetime。
DAY_SECONDS = 86400
#: krbtgt 的 sAMAccountName 固定，大小写不敏感。
KRBTGT_SAM = "krbtgt"

PATH_METHODS = (
    "AD-PATH-ASREP",
    "AD-PATH-KERBEROAST",
    "AD-PATH-UNCONSTRAINED-DELEG",
    "AD-PATH-PROTOCOL-TRANSITION",
    "AD-PATH-ADMINCOUNT-ORPHAN",
    "AD-PATH-WEAK-PASSWORD-POLICY",
    "AD-PATH-SIDHISTORY",
    "AD-PATH-LAPS-MISSING",
    "AD-PATH-KRBTGT-STALE",
)

#: Honest statement of the basis for judgment - Each path's evidence must include it.
_HONESTY = (
    "本判定完全基于 LDAP 目录中**已有的属性值**得出，未做任何认证尝试、"
    "未请求任何票据。它表示**条件成立**，实际可利用性需人工确认"
    "（例如账户是否启用、口令强度、是否受 Protected Users / NOT_DELEGATED 保护、"
    "以及攻击者当前是否已在域内）。"
)


def _as_int(value: Any) -> int:
    """把属性值转 int；转不了返回 0（坏值不得崩、也不得编造判定）。"""
    if isinstance(value, (list, tuple)):
        value = value[0] if value else None
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _norm_dn(value: Any) -> str:
    """DN 归一：小写 + 去首尾空白，用于跨查询关联（groups.member ↔ 主体 DN）。"""
    return str(value or "").strip().lower()


def _as_optional_int(value: Any) -> Optional[int]:
    """属性值 → int；**取不到就返回 None**（与 `_as_int` 的 0 有本质区别）。

    ⚠️ 这个区别就是"缺属性不得当成命中"的实现基础：`lockoutThreshold` 缺失时
       必须得到 None 而不是 0 —— 否则"读不到"会被判成"永不锁定"（凭空造 Medium）。
    """
    if isinstance(value, (list, tuple)):
        if not value:
            return None
        value = value[0]
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _present(value: Any) -> bool:
    """属性值是否**真的有内容**（ldap3 在属性不存在时给 None / 空列表 / 空串）。"""
    if isinstance(value, (list, tuple)):
        return any(_present(item) for item in value)
    return value is not None and value != "" and value != b""


def _filetime_to_unix(value: Any) -> Optional[float]:
    """FILETIME（1601-01-01 基准，100ns 一个 tick）→ Unix 秒。

    ⚠️ 基准是 1601 而不是 1970：漏掉 `FILETIME_EPOCH_OFFSET_SECONDS` 会把所有
       时间戳抬到 30000 年后，于是**任何**口令都被判成"刚改过"（全漏报）；
       反过来把秒当 tick 又会全部判成"陈旧"（全误报）。两种都钉死在测试里。
    哨兵值 0 / 0x7FFFFFFFFFFFFFFF / 坏值 ⇒ None（不判定）。
    """
    raw = _as_optional_int(value)
    if raw is None or raw <= 0 or raw >= FILETIME_NEVER:
        return None
    unix = raw / float(FILETIME_TICKS_PER_SECOND) - FILETIME_EPOCH_OFFSET_SECONDS
    return unix if unix > 0 else None


def _filetime_age_days(value: Any, now_ts: Optional[float]) -> Optional[float]:
    """属性时间戳距 `now_ts` 多少天；时间不可换算 / 基准缺失 ⇒ None（不判定）。"""
    unix = _filetime_to_unix(value)
    if unix is None or now_ts is None:
        return None
    try:
        age = (float(now_ts) - unix) / DAY_SECONDS
    except (TypeError, ValueError):
        return None
    return age if age >= 0 else None


def _is_domain_controller(principal: Mapping[str, Any]) -> bool:
    """该计算机账户是否域控：UAC 的 SERVER_TRUST_ACCOUNT 位，或 DN 在
    `OU=Domain Controllers` 下（任一成立即算，避免漏判）。"""
    if _as_int(principal.get("uac")) & UAC_SERVER_TRUST_ACCOUNT:
        return True
    if principal.get("is_dc") is True:
        return True
    return "ou=domain controllers" in _norm_dn(principal.get("dn"))


def _is_gmsa(principal: Mapping[str, Any]) -> bool:
    """该计算机账户其实是 gMSA（群组托管服务账户）—— gMSA 不需要 LAPS。"""
    return principal.get("gmsa") is True or _present(principal.get("gmsa_membership"))


def _principal_node(dn: str, kind: str, sam: str) -> Dict[str, str]:
    return {"id": f"principal:{dn}", "kind": kind, "label": sam or dn}


def _privilege_node(group_name: str) -> Dict[str, str]:
    return {"id": f"privilege:{group_name.lower()}", "kind": "privilege", "label": group_name}


def _path(
    dn: str,
    method: str,
    title: str,
    severity: str,
    confidence: str,
    description: str,
    evidence: str,
    recommendation: str,
    technique: str,
    node_kind: str,
    sam: str,
    privilege: Optional[str] = None,
) -> Dict[str, Any]:
    """组装一条攻击路径（引擎侧会用 `_finding()` 补上 url/method/parameter）。"""
    nodes: List[Dict[str, str]] = [_principal_node(dn, node_kind, sam)]
    edges: List[Dict[str, str]] = []
    if privilege:
        nodes.append(_privilege_node(privilege))
        edges.append(
            {
                "from": f"principal:{dn}",
                "to": f"privilege:{privilege.lower()}",
                "technique": technique,
            }
        )
    else:
        edges.append({"from": f"principal:{dn}", "to": "impact:domain-compromise", "technique": technique})
    return {
        "dn": dn,
        "method": method,
        "title": title,
        "severity": severity,
        "confidence": confidence,
        "description": description,
        "evidence": f"{evidence}\n\n⚠️ {_HONESTY}",
        "recommendation": recommendation,
        "attack_path": {
            "nodes": nodes,
            "edges": edges,
            "technique": technique,
        },
    }


def _delegation_blocked(uac: int) -> bool:
    """`NOT_DELEGATED` 置位 = 该主体被明确标记为不可委派（加固）。"""
    return bool(uac & UAC_NOT_DELEGATED)


def analyze_ad_attack_paths(
    principals: Sequence[Mapping[str, Any]],
    group_members: Mapping[str, Sequence[str]],
    domain: Optional[Mapping[str, Any]] = None,
    now_ts: Optional[float] = None,
) -> List[Dict[str, Any]]:
    """对已在内存里的目录条目做跨查询关联，产出攻击路径。

    Args:
        principals: 每个元素形如
            ``{"dn": str, "sam": str, "kind": "user"|"computer",
               "uac": int, "spn": bool, "admin_count": int,
               "sid_history": int|None, "pwd_last_set": int|None,
               "enc_types": int|None, "last_logon": int|None,
               "laps": bool|None, "os": str|None, "is_dc": bool,
               "gmsa": bool, "gmsa_membership": Any}``。
            ``kind`` 不是 ``"user"`` / ``"computer"`` 时该元素被忽略。
            ⚠️ 新增字段的**缺失（键不存在）与 None 同义**：一律视为"未知"，
            不判定、不当成命中；只有 ``laps is False``（属性已请求且确实没有）
            才算"没有 LAPS"。
        group_members: ``{组名: [成员 DN, ...]}``。只有名字落在
            :data:`PRIVILEGED_GROUPS` 里的组会被用于"是否特权"判定。
        domain: 域对象（domainDNS）在这次 search 里取回的策略属性，形如
            ``{"dn": str, "lockout_threshold": int|str|None,
               "lockout_duration": ..., "min_pwd_length": ..., "max_pwd_age": ...}``。
            缺失 / None = 不判定（**不是**"永不锁定"）。
        now_ts: Unix 秒的"当前时间"基准。`pwdLastSet` 的年龄必须由调用方给基准：
            本模块只 import ``typing``（零网络铁律的守卫），不读系统时钟。
            为 None 时跳过全部"时间相关"判定（不猜、不编）。

    Returns:
        攻击路径列表，每项含 ``dn`` / ``method`` / ``title`` / ``severity`` /
        ``confidence`` / ``description`` / ``evidence`` / ``recommendation`` /
        ``attack_path``。无命中返回 ``[]``（不是错误）。
    """
    privileged_dns: set = set()
    privileged_group_name: Dict[str, str] = {}
    for gname, members in (group_members or {}).items():
        key = str(gname or "").strip().lower()
        if key not in PRIVILEGED_GROUPS:
            continue
        for member in members or ():
            normalized = _norm_dn(member)
            if normalized:
                privileged_dns.add(normalized)
                privileged_group_name.setdefault(normalized, str(gname))

    out: List[Dict[str, Any]] = []
    for principal in principals or ():
        dn = str(principal.get("dn") or "").strip()
        if not dn:
            continue
        kind = str(principal.get("kind") or "").strip().lower()
        if kind not in ("user", "computer"):
            continue
        sam = str(principal.get("sam") or "")
        uac = _as_int(principal.get("uac"))
        disabled = bool(uac & UAC_ACCOUNTDISABLE)
        group_name = privileged_group_name.get(_norm_dn(dn))
        is_privileged = group_name is not None
        rank = "Critical" if is_privileged else "High"

        # ② AS-REP Roastable: Not enabled Kerberos pre-authentication, and the account **is not disabled**.
        # ⚠️ Not checking "disabled" would report disabled old accounts as exploitable (there is an accuracy gap in the existing implementation).
        if (uac & UAC_DONT_REQ_PREAUTH) and not disabled:
            out.append(
                _path(
                    dn, "AD-PATH-ASREP",
                    "AD 账户未启用 Kerberos 预认证（AS-REP Roastable）",
                    rank, "high",
                    f"{sam or dn} 的 userAccountControl 含 DONT_REQ_PREAUTH(0x00400000) "
                    f"且账户未被禁用：任何**无需凭据**的攻击者都可向其请求 AS-REP 并离线破解。",
                    f"userAccountControl = {hex(uac)}（DONT_REQ_PREAUTH 置位，ACCOUNTDISABLE 未置位）"
                    + (f"；该主体是特权组「{group_name}」成员。" if is_privileged else ""),
                    "为所有账户启用 Kerberos 预认证；确需豁免的账户改用长随机口令 + 强监控。",
                    "T1558.004", kind, sam, group_name,
                )
            )

        # ③ Kerberoastable: Has SPN and the account **is not disabled**.
        if principal.get("spn") and not disabled:
            out.append(
                _path(
                    dn, "AD-PATH-KERBEROAST",
                    "AD 服务账户存在 SPN（Kerberoastable）",
                    rank, "high",
                    f"{sam or dn} 注册了 servicePrincipalName：任何**已认证的普通域用户**"
                    f"都可请求其服务票据并离线破解服务账户口令。",
                    "servicePrincipalName 非空"
                    + (f"；该主体是特权组「{group_name}」成员。" if is_privileged else ""),
                    "把服务账户口令改为 25 位以上随机值，或迁移到 groupManaged Service Account（gMSA）。",
                    "T1558.003", kind, sam, group_name,
                )
            )

        # ⚠️ It is necessary to judge NOT_DELEGATED: It is a common strengthening measure, not checking would result in false positives.
        if (uac & UAC_TRUSTED_FOR_DELEGATION) and not _delegation_blocked(uac):
            out.append(
                _path(
                    dn, "AD-PATH-UNCONSTRAINED-DELEG",
                    "AD 主体启用无约束委派（可转储他方 TGT）",
                    "High", "medium",
                    f"{sam or dn} 的 userAccountControl 含 TRUSTED_FOR_DELEGATION(0x00080000) "
                    f"且未置 NOT_DELEGATED：任何能让该主体承载其认证的服务，"
                    f"都可把对方的 TGT 缓存到本地并被转储 ⇒ 可冒充被委派用户。",
                    f"userAccountControl = {hex(uac)}"
                    f"（TRUSTED_FOR_DELEGATION 置位，NOT_DELEGATED 未置位）",
                    "改为基于资源的约束委派（RBCD）或约束委派；"
                    "并把敏感账户加入 Protected Users 组 / 置 NOT_DELEGATED 位。",
                    "T1558", kind, sam, group_name,
                )
            )

        if (
            (uac & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION)
            and (uac & UAC_TRUSTED_FOR_DELEGATION)
            and not _delegation_blocked(uac)
        ):
            out.append(
                _path(
                    dn, "AD-PATH-PROTOCOL-TRANSITION",
                    "AD 主体同时启用协议转换与委派（可冒充任意用户）",
                    "Critical", "medium",
                    f"{sam or dn} 同时置了 TRUSTED_TO_AUTH_FOR_DELEGATION(0x01000000) 与 "
                    f"TRUSTED_FOR_DELEGATION(0x00080000)：可对**任意**用户执行 S4U2Self + "
                    f"S4U2Proxy，无需该用户口令即可取得其可转发票据。",
                    f"userAccountControl = {hex(uac)}"
                    f"（TRUSTED_TO_AUTH_FOR_DELEGATION 与 TRUSTED_FOR_DELEGATION 同时置位，"
                    f"NOT_DELEGATED 未置位）",
                    "移除协议转换（除非有明确的业务需求）；"
                    "确需约束委派时只保留 TRUSTED_TO_AUTH_FOR_DELEGATION 并限定 "
                    "msDS-AllowedToDelegateTo 列表。",
                    "T1134.001", kind, sam, group_name,
                )
            )

        if _as_int(principal.get("admin_count")) > 0 and not is_privileged:
            out.append(
                _path(
                    dn, "AD-PATH-ADMINCOUNT-ORPHAN",
                    "AD 主体 adminCount=1 但已不在特权组（ACL 残留）",
                    "Medium", "medium",
                    f"{sam or dn} 的 adminCount 为 "
                    f"{_as_int(principal.get('admin_count'))}，但它不在任何被识别的特权组里："
                    f"该主体曾被 AdminSDHolder/SDProp 保护过，其 ACL 可能仍保留特权，"
                    f"移除组成员关系**不会**自动清理（需管理员手动重置 ACL）。",
                    f"adminCount = {_as_int(principal.get('admin_count'))}；"
                    f"未在 PRIVILEGED_GROUPS {sorted(PRIVILEGED_GROUPS)} 的成员列表中找到该 DN",
                    "对被移除特权的主体手动重置 ACL（去继承 + 置空），或启用 AdminSDHolder 巡检。",
                    "T1098", kind, sam, None,
                )
            )

        # ⑤ sIDHistory 非空 ⇒ 该主体可能继承**旧域**的权限（跨域 SID 历史）。
        # ⚠️ 属性缺失（None）与"读到空列表（0 条）"必须分开：前者不判定，
        #    否则每个用户都会被报成"存在 SID 历史"（全量误报）。
        sid_history = principal.get("sid_history")
        if isinstance(sid_history, int) and sid_history > 0:
            out.append(
                _path(
                    dn, "AD-PATH-SIDHISTORY",
                    "AD 主体存在跨域 SID 历史（sIDHistory 非空）",
                    "Critical" if is_privileged else "High", "medium",
                    f"{sam or dn} 的 sIDHistory 含 {sid_history} 条 SID：域迁移/信任关系留下的"
                    f"旧域 SID 会随该主体的访问令牌一起下发；若资源仍信任旧域，它可能"
                    f"**继承旧域权限**（跨域 SID 历史注入的攻击面）。",
                    f"sIDHistory 属性非空（{sid_history} 条）"
                    + (f"；该主体是特权组「{group_name}」成员。" if is_privileged else ""),
                    "清理不再需要的 sIDHistory；对域信任启用 SID Filtering / 隔离式信任，"
                    "避免旧域 SID 被采信。",
                    "T1134.005", kind, sam, group_name,
                )
            )

        # ⑥ LAPS 缺失 ⇒ 本机管理员口令仍在人工管理（可能跨机复用 ⇒ 可横向）。
        # ⚠️ 只有 `laps is False`（两项 LAPS 属性**确实请求过**且都没取回）才判定；
        #    None = 没请求/读不到 ⇒ 不判定。DC 与 gMSA 不参与（它们不吃 LAPS）。
        if kind == "computer" and principal.get("laps") is False:
            if not _is_domain_controller(principal) and not _is_gmsa(principal):
                os_name = str(principal.get("os") or "").strip()
                severity = "Medium" if "server" in os_name.lower() else "Low"
                os_note = (
                    f"；operatingSystem = {os_name}"
                    if os_name
                    else "；operatingSystem 未取回，按 Low 计（不据此升级）"
                )
                out.append(
                    _path(
                        dn, "AD-PATH-LAPS-MISSING",
                        "AD 计算机未部署 LAPS（本机管理员口令可能复用）",
                        severity, "medium",
                        f"{sam or dn} 既无 ms-Mcs-AdmPwd（旧版 LAPS）也无 msLAPS-Password"
                        f"（Windows LAPS），且不是域控/不是 gMSA：本机管理员口令由人工管理，"
                        f"容易在多台机器间**复用**，也更容易被本地文件/内存采集后在域内**横向**。",
                        "ms-Mcs-AdmPwd 与 msLAPS-Password 均未取回（两项属性都已请求）；"
                        "该主体不是域控、也不是 gMSA" + os_note,
                        "部署 Windows LAPS（或旧版 LAPS）并为每台机器设置独立随机本机管理员口令；"
                        "对已泄露过的统一口令做全量轮换。",
                        "T1078.003", kind, sam, None,
                    )
                )

        # ⑦ krbtgt 口令陈旧 ⇒ Golden Ticket 的缓解前提不成立。
        # ⚠️ pwdLastSet 是 FILETIME（1601 基准）；基准时间缺失/哨兵值 ⇒ 不判定。
        if kind == "user" and sam.strip().lower() == KRBTGT_SAM:
            raw_pwd = principal.get("pwd_last_set")
            age_days = _filetime_age_days(raw_pwd, now_ts)
            if age_days is not None and age_days > KRBTGT_STALE_DAYS:
                out.append(
                    _path(
                        dn, "AD-PATH-KRBTGT-STALE",
                        "AD krbtgt 口令超过 180 天未轮换（Golden Ticket 缓解失效）",
                        "Medium", "medium",
                        f"krbtgt 的 pwdLastSet 距今约 {age_days:.0f} 天（阈值 {KRBTGT_STALE_DAYS} 天）："
                        f"Golden Ticket 的可伪造时长直接取决于 krbtgt 密钥的年龄，"
                        f"口令越久未轮换，历史密钥（.history）可用的时间窗口越长。",
                        f"pwdLastSet = {raw_pwd}（FILETIME，1601-01-01 基准）"
                        f"⇒ 距今 {age_days:.1f} 天 > {KRBTGT_STALE_DAYS} 天",
                        "按微软指引轮换 krbtgt 口令**两次**（间隔 ≥ 最长票据寿命），"
                        "并监控 4769/4624 中的异常票据使用。",
                        "T1558.001", kind, sam, None,
                    )
                )

    # ⑧ 域级：口令锁定策略为"永不锁定" ⇒ 口令喷洒没有速率上限。
    # ⚠️ 只有**明确读到 0** 才算命中；None（属性缺失/读不到）一律不判定。
    if domain:
        domain_dn = str(domain.get("dn") or "").strip()
        threshold = _as_optional_int(domain.get("lockout_threshold"))
        if domain_dn and threshold == 0:
            parts = ["lockoutThreshold = 0 ⇒ 口令错误**永不**触发账户锁定"]
            for key, label in (
                ("lockout_duration", "lockoutDuration"),
                ("min_pwd_length", "minPwdLength"),
                ("max_pwd_age", "maxPwdAge"),
            ):
                value = _as_optional_int(domain.get(key))
                if value is not None:
                    parts.append(f"{label} = {value}（属性原值，未做单位换算）")
            out.append(
                _path(
                    domain_dn, "AD-PATH-WEAK-PASSWORD-POLICY",
                    "AD 域口令锁定策略为「永不锁定」（可无限次口令喷洒）",
                    "Medium", "high",
                    f"域对象 {domain_dn} 的 lockoutThreshold=0：任何人对任意账户都可以"
                    f"**无限次**尝试口令而不触发锁定 ⇒ 口令喷洒/在线爆破没有速率上限，"
                    f"弱口令账户会被逐个猜中。",
                    "；".join(parts),
                    "设置 lockoutThreshold（如 5–10 次）并配合 lockoutDuration；"
                    "对特权账户启用细粒度口令策略，并监控 4625 登录失败事件。",
                    "T1110.003", "domain", domain_dn, None,
                )
            )

    return out


def missing_attribute_report(
    principals: Sequence[Mapping[str, Any]],
    domain: Optional[Mapping[str, Any]] = None,
) -> List[str]:
    """汇总"因属性缺失而没有判定"的项目（调用方打**一条** debug 即可）。

    ⚠️ 这是本模块诚实性的一半：判定失败必须留痕。少了它，"目录里本来就没有该属性"
    与"我们没取到该属性"在报告里长得一模一样（本项目头号缺陷族）。

    只统计**会改写判定结果**的属性：sIDHistory / LAPS 两项 / krbtgt 的 pwdLastSet /
    domain 的 lockoutThreshold。`msDS-SupportedEncryptionTypes`、`lastLogonTimestamp`
    这类"缺了也照常判定（只是少一段补充证据）"的属性不在此列，免得刷屏。
    """
    pool = list(principals or ())
    users = [p for p in pool if str(p.get("kind") or "").strip().lower() == "user"]
    computers = [p for p in pool if str(p.get("kind") or "").strip().lower() == "computer"]
    notes: List[str] = []

    sid_unknown = sum(1 for p in users if p.get("sid_history") is None)
    if sid_unknown:
        notes.append(
            f"sIDHistory 未取到（{sid_unknown}/{len(users)} 个用户）⇒ 跳过 SID 历史判定"
        )

    laps_unknown = sum(1 for p in computers if p.get("laps") is None)
    if laps_unknown:
        laps_names = " / ".join(LAPS_ATTRIBUTES)
        notes.append(
            f"{laps_names} 未取到（{laps_unknown}/{len(computers)} 台计算机）"
            f"⇒ 跳过 LAPS 缺失判定"
        )

    krbtgt = next(
        (p for p in users if str(p.get("sam") or "").strip().lower() == KRBTGT_SAM), None
    )
    if krbtgt is not None:
        raw_pwd = krbtgt.get("pwd_last_set")
        if raw_pwd is None:
            notes.append("krbtgt 的 pwdLastSet 未取到 ⇒ 跳过口令陈旧判定")
        elif _filetime_to_unix(raw_pwd) is None:
            notes.append(
                f"krbtgt 的 pwdLastSet={raw_pwd} 不可换算（0/哨兵/坏值）⇒ 跳过口令陈旧判定"
            )

    if domain is not None and _as_optional_int(domain.get("lockout_threshold")) is None:
        notes.append("domain.lockoutThreshold 未取到 ⇒ 跳过弱口令策略判定")

    return notes
