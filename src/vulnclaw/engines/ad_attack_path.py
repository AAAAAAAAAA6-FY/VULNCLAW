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
    "PRIVILEGED_GROUPS",
    "PATH_METHODS",
    "analyze_ad_attack_paths",
]

# ── userAccountControl 位值 ──────────────────────────────────────────────
# ⚠️ 这里**故意重列**而不是从 `ad_enum_engine` import：`ad_enum_engine` 要
#    import 本模块来产出路径 finding，反向 import 会成环。
#    漂移风险由守卫测试 `test_path_uac_bits_match_engine` 消除。
UAC_ACCOUNTDISABLE = 0x00000002
UAC_TRUSTED_FOR_DELEGATION = 0x00080000
UAC_NOT_DELEGATED = 0x00100000
UAC_DONT_REQ_PREAUTH = 0x00400000
UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x01000000

#: 特权组名（小写）。只认这三个 —— 与 `ad_enum_engine._entry_finding` 的
#: `groups` 分支同口径，但用途不同：那边是"这个组存在"，这边是"**谁是它的成员**"。
PRIVILEGED_GROUPS = frozenset({"domain admins", "enterprise admins", "administrators"})

#: 本模块会产出的全部 `method` 字面量（用于测试断言"没有第 6 种"）。
PATH_METHODS = (
    "AD-PATH-ASREP",
    "AD-PATH-KERBEROAST",
    "AD-PATH-UNCONSTRAINED-DELEG",
    "AD-PATH-PROTOCOL-TRANSITION",
    "AD-PATH-ADMINCOUNT-ORPHAN",
)

#: 判定依据的诚实声明 —— 每条路径的 evidence 都必须带上它。
#: 本模块**没有**做任何"实际可利用"的验证，不许在文案里暗示已验证。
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
) -> List[Dict[str, Any]]:
    """对已在内存里的目录条目做跨查询关联，产出攻击路径。

    Args:
        principals: 每个元素形如
            ``{"dn": str, "sam": str, "kind": "user"|"computer",
               "uac": int, "spn": bool, "admin_count": int}``。
            ``kind`` 不是 ``"user"`` / ``"computer"`` 时该元素被忽略。
        group_members: ``{组名: [成员 DN, ...]}``。只有名字落在
            :data:`PRIVILEGED_GROUPS` 里的组会被用于"是否特权"判定。

    Returns:
        攻击路径列表，每项含 ``dn`` / ``method`` / ``title`` / ``severity`` /
        ``confidence`` / ``description`` / ``evidence`` / ``recommendation`` /
        ``attack_path``。无命中返回 ``[]``（不是错误）。
    """
    # ① 先把特权组成员收集成集合（一次扫描，O(总成员数)）。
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
        # 特权主体的所有路径统一升到 Critical —— 这才是"攻击路径"相对
        # "属性罗列"的增量：同一个属性组合，落在域管账户上意义完全不同。
        rank = "Critical" if is_privileged else "High"

        # ② AS-REP Roastable：未启用 Kerberos 预认证，且账户**未禁用**。
        #    ⚠️ 不看"是否禁用"就会把禁用的旧账户报成可利用（既有实现的精度缺口）。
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

        # ③ Kerberoastable：有 SPN 且账户**未禁用**。
        if principal.get("spn") and not disabled:
            out.append(
                _path(
                    dn, "AD-PATH-KERBEROAST",
                    "AD 服务账户存在 SPN（Kerberoastable）",
                    rank, "high",
                    f"{sam or dn} 注册了 servicePrincipalName：任何**已认证的普通域用户**"
                    f"都可请求其服务票据并离线破解服务账户口令。",
                    f"servicePrincipalName 非空"
                    + (f"；该主体是特权组「{group_name}」成员。" if is_privileged else ""),
                    "把服务账户口令改为 25 位以上随机值，或迁移到 groupManaged Service Account（gMSA）。",
                    "T1558.003", kind, sam, group_name,
                )
            )

        # ④ 无约束委派：TRUSTED_FOR_DELEGATION 且**非** NOT_DELEGATED。
        #    ⚠️ 判 NOT_DELEGATED 是必须的：它是常见加固手段，不看就误报。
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

        # ⑤ 协议转换 + 可委派：TRUSTED_TO_AUTH_FOR_DELEGATION **且** TRUSTED_FOR_DELEGATION。
        #    ⚠️ 前者**单独置位是正常配置**（约束委派），只有同现才报 —— 见 §5.1 反向对照。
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

        # ⑥ adminCount 残留：曾被 SDProp 保护过、但已不在特权组。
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

    return out
