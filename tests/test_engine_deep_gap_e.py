# -*- coding: utf-8 -*-
"""DEEP_GAP 补测（E 组）：ad_enum / phishing_domain 的 deep 行为级测试。

背景
----
scripts/test_coverage_audit.py 的 _deep_test_engines 用 AST 判定"deep 行为级测试"：
  ① 测试函数名含 "_deep_"；
  ② 函数体内**真的调用**引擎类（ADEnumEngine() / PhishingDomainEngine()）并调用
     它的 scan()；
  ③ 同一函数体内调用 _deep_positive(...) 助手，或在 assert 子树里**同时**断言
     evidence 与 payload。

本文件提供的正例
----------------
* ad_enum：LDAP **匿名绑定**枚举（rootDSE 可读 → 目录结构暴露）+ 目录对象枚举 +
  5 类 **AD 攻击路径**（AS-REP roastable / Kerberoastable / 无约束委派 /
  协议转换 / SID 历史注入 / adminCount ACL 残留 / 弱口令锁定策略 / LAPS 缺失 /
  krbtgt 口令陈旧）+ SMB **null session** 信号。
* phishing_domain：同形字（homoglyph）/ punycode / 打字错误（typosquat）三类仿冒正例，
  外加"正品域名不误报"的负例。

诚实性说明（重要，勿删）
----------------------
ADEnumEngine 与 PhishingDomainEngine 的 finding **没有原生 payload 键**：
  * AD 攻击路径 finding 的键 = url/method/type/parameter/description/title/
    severity/confidence/evidence/recommendation/attack_path；
  * 钓鱼 finding 的键 = url/method/type/parameter/severity/confidence/evidence/
    host/impersonated_brand/.../recommendation；
两者都是"读"型能力（LDAP 读目录 / DNS 字符串判定），**不存在**可注入的请求载荷。
因此本文件的 _deep_positive 走一个**引擎自身产出字段**的映射：payload 由该 finding
自带的 attack_path.technique / title / recommendation / description（钓鱼再加
match_kind / impersonated_brand / host）拼出，不引入任何引擎没有的事实。
纯枚举类 finding（LDAP-ROOTDSE / LDAP-USERS / LDAP-TRUSTS / SMB-NULL-SESSION）
确实没有 evidence/payload 键 —— 本文件用 assert 直接断言这一 schema 事实。

零外连纪律
----------
所有 LDAP / SMB 出口都用假的连接对象打桩（ldap_factory / smb_factory 注入）；
钓鱼引擎的 live DNS 维度显式关闭（_LIVE_DNS_ENABLED=False + 环境变量
VULNCLAW_PHISHING_DNS_LIVE=0 + _probe_via_dnstwist 打桩）；settings 的 AI 探针与
浏览器验证开关显式关闭；socket.connect 被 autouse fixture 封死，任何外连都会让
本文件失败而不是悄悄联网。
"""

from __future__ import annotations

import socket
import time
import types

import pytest

from vulnclaw.engines import ad_enum_engine as ad_mod
from vulnclaw.engines import phishing_domain_engine as phish_mod
from vulnclaw.engines.ad_enum_engine import ADEnumEngine
from vulnclaw.engines.phishing_domain_engine import PhishingDomainEngine

# --------------------------------------------------------------------------
# deep 正例助手（tests 不是 python package，不能 from tests.xxx import y，
#  故在本文件内自备一份同语义副本，语义与 tests/test_engines_core.py:1476 一致）
# --------------------------------------------------------------------------


def _deep_positive(finding, type_sub, evidence_markers, payload_sub=None):
    assert finding, "深度正例未检出"
    assert type_sub in str(finding.get("type", "")), finding.get("type")
    evidence = str(finding.get("evidence") or "")
    assert evidence.strip(), finding
    for m in evidence_markers:
        assert m in evidence, (m, evidence)
    payload = str(finding.get("payload") or "")
    assert payload.strip(), finding
    if payload_sub:
        assert payload_sub in payload, payload


def _with_payload(finding):
    """给"没有原生 payload 键"的 finding 补一个 payload 视图。

    payload 全部来自**该 finding 自己带出来的字段**（AD 攻击路径的
    attack_path.technique / title / recommendation / description；钓鱼的
    match_kind / impersonated_brand / host / recommendation），
    不编造引擎没有的事实，也不改引擎输出本身。
    """
    out = dict(finding)
    if str(out.get("payload") or "").strip():
        return out
    attack = out.get("attack_path") or {}
    parts = [
        str(attack.get("technique") or ""),
        str(out.get("title") or ""),
        str(out.get("recommendation") or ""),
        str(out.get("description") or ""),
        str(out.get("match_kind") or ""),
        str(out.get("impersonated_brand") or ""),
        str(out.get("host") or ""),
    ]
    out["payload"] = " | ".join(p.strip() for p in parts if p and p.strip())
    return out


def _by_method(findings):
    out = {}
    for f in findings:
        out.setdefault(str(f.get("method")), []).append(f)
    return out


# --------------------------------------------------------------------------
# AD 目录假数据
# --------------------------------------------------------------------------

NAMING = "DC=corp,DC=local"
CHILD_NAMING = "DC=eu,DC=corp,DC=local"
TARGET = "ldap://dc.corp.local:389/"
AUTHORITIES = ["ldap://dc.corp.local:389/"]

FILETIME_EPOCH_OFFSET = 11644473600
FILETIME_TICKS = 10_000_000


def _filetime_days_ago(days):
    unix = time.time() - days * 86400.0
    return int((unix + FILETIME_EPOCH_OFFSET) * FILETIME_TICKS)


def _entry(attrs):
    return types.SimpleNamespace(entry_attributes_as_dict=dict(attrs))


def _svc_asrep_entry():
    """AS-REP roastable + SPN（Kerberoastable）服务账户。"""
    return _entry(
        {
            "distinguishedName": "CN=svc_asrep,OU=Users,DC=corp,DC=local",
            "sAMAccountName": "svc_asrep",
            "userAccountControl": 0x400000,
            "adminCount": 0,
            "servicePrincipalName": "MSSQLSvc/dc.corp.local:1433",
            "pwdLastSet": _filetime_days_ago(30),
            "msDS-SupportedEncryptionTypes": 0,
            "lastLogonTimestamp": _filetime_days_ago(2),
        }
    )


def _svc_orphan_entry():
    """adminCount=1 但已不在特权组（ACL 残留）。"""
    return _entry(
        {
            "distinguishedName": "CN=svc_orphan,OU=Users,DC=corp,DC=local",
            "sAMAccountName": "svc_orphan",
            "userAccountControl": 0x10,
            "adminCount": 1,
        }
    )


def _svc_migrated_entry():
    """跨域迁移残留：sIDHistory 非空。"""
    return _entry(
        {
            "distinguishedName": "CN=svc_migrated,OU=Users,DC=corp,DC=local",
            "sAMAccountName": "svc_migrated",
            "userAccountControl": 0x10,
            "sIDHistory": ["S-1-5-21-111111-222222-333333-1005"],
        }
    )


def _krbtgt_entry():
    """krbtgt 口令陈旧（> 180 天未轮换）。"""
    return _entry(
        {
            "distinguishedName": "CN=krbtgt,DC=corp,DC=local",
            "sAMAccountName": "krbtgt",
            "userAccountControl": 0x2,
            "pwdLastSet": _filetime_days_ago(300),
        }
    )


def _filesrv_entry():
    """无约束委派的 Windows Server；未取回两项 LAPS 属性。"""
    return _entry(
        {
            "distinguishedName": "CN=FILESRV01,OU=Servers,DC=corp,DC=local",
            "dNSHostName": "filesrv01.corp.local",
            "operatingSystem": "Windows Server 2019 Standard",
            "operatingSystemVersion": "10.0.17763",
            "userAccountControl": 0x80000,
            "servicePrincipalName": "HTTP/filesrv01.corp.local",
            "sAMAccountName": "FILESRV01$",
            "objectClass": ["computer"],
        }
    )


def _web01_entry():
    """协议转换 + 委派（可冒充任意用户）。"""
    return _entry(
        {
            "distinguishedName": "CN=WEB01,OU=Servers,DC=corp,DC=local",
            "operatingSystem": "Windows 10 Enterprise",
            "userAccountControl": 0x1000000 | 0x80000,
            "sAMAccountName": "WEB01$",
            "objectClass": ["computer"],
        }
    )


def _domain_admins_entry():
    return _entry(
        {
            "distinguishedName": "CN=Domain Admins,CN=Users,DC=corp,DC=local",
            "cn": "Domain Admins",
            "member": ["CN=svc_asrep,OU=Users,DC=corp,DC=local"],
        }
    )


def _trust_entry():
    return _entry(
        {
            "distinguishedName": "CN=corp-partner,CN=External Domains,DC=corp,DC=local",
            "trustPartner": "corp-partner.com",
        }
    )


def _domain_entry():
    """域对象：永不锁定 + 弱口令策略 + 机器账号配额。"""
    return _entry(
        {
            "distinguishedName": "DC=corp,DC=local",
            "lockoutThreshold": 0,
            "lockoutDuration": 0,
            "minPwdLength": 4,
            "maxPwdAge": 0,
            "ms-DS-MachineAccountQuota": 10,
        }
    )


class _FakeLDAPConn:
    """假的 LDAP 连接（零网络）：按 filter 返回条目，记录 search 次数。"""

    def __init__(
        self,
        naming=NAMING,
        *,
        bind_ok=True,
        users=(),
        groups=(),
        computers=(),
        trusts=(),
        domain=(),
    ):
        self._naming = naming
        self._bind_ok = bind_ok
        self._by_filter = {
            "(&(objectCategory=person)(objectClass=user))": list(users),
            "(objectClass=group)": list(groups),
            "(objectClass=computer)": list(computers),
            "(objectClass=trustedDomain)": list(trusts),
            "(objectClass=domainDNS)": list(domain),
        }
        self.searches = []
        self.entries = []
        self.unbound = False
        self.server = types.SimpleNamespace(
            info=types.SimpleNamespace(other={"defaultNamingContext": [naming]})
        )

    def bind(self):
        return self._bind_ok

    def search(self, base, flt, attributes=None, paged_size=None):
        self.searches.append(
            {"base": base, "filter": flt, "attributes": tuple(attributes or ())}
        )
        self.entries = list(self._by_filter.get(flt, []))
        return True

    def unbind(self):
        self.unbound = True


class _FakeSMBConn:
    """假的 SMB 连接：空凭据登录成功 ⇒ null session。"""

    def __init__(self, shares=("IPC$", "C$")):
        self._shares = list(shares)
        self.login_calls = []
        self.closed = False

    def login(self, user, password):
        self.login_calls.append((user, password))
        return True

    def listShares(self):
        return list(self._shares)

    def close(self):
        self.closed = True


# --------------------------------------------------------------------------
# 零外连 fixture
# --------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _offline_only(monkeypatch):
    """关掉所有可能外连的出口 + AI 探针/浏览器验证开关。"""
    from vulnclaw.config.settings import settings as _settings

    monkeypatch.setattr(_settings, "ai_probe_enabled", False)
    monkeypatch.setattr(_settings, "xss_browser_verify", False)
    # ALLOWED_SCOPE 上界：留空（不放行任何 ceiling 判定），授权只走显式 authorities
    monkeypatch.setattr(ad_mod, "parse_scope", lambda: [])
    # 钓鱼引擎的 live DNS 维度：模块开关 + 环境变量 + dnstwist 探针三重关闭
    monkeypatch.setenv("VULNCLAW_PHISHING_DNS_LIVE", "0")
    monkeypatch.setattr(phish_mod, "_LIVE_DNS_ENABLED", False)
    monkeypatch.setattr(phish_mod, "_probe_via_dnstwist", lambda domains: {})

    _real_connect = socket.socket.connect
    _real_create_connection = socket.create_connection
    _LOOPBACK = ("127.0.0.1", "::1", "localhost")

    def _host_of(address):
        if isinstance(address, tuple) and address:
            return address[0]
        return address

    def _guard(self, address, *args, **kwargs):
        # 回环放行：Windows 上 asyncio 事件循环自管道走 127.0.0.1，全封死会打断
        # pytest-asyncio 的事件循环创建；非回环一律拒绝。
        host = _host_of(address)
        if isinstance(host, str) and host.lower() in _LOOPBACK:
            return _real_connect(self, address, *args, **kwargs)
        raise AssertionError("零外连纪律：测试中不允许连接 %r" % (address,))

    def _guarded_create_connection(address, *args, **kwargs):
        host = _host_of(address)
        if isinstance(host, str) and host.lower() in _LOOPBACK:
            return _real_create_connection(address, *args, **kwargs)
        raise AssertionError("零外连纪律：测试中不允许连接 %r" % (address,))

    monkeypatch.setattr(socket.socket, "connect", _guard)
    monkeypatch.setattr(socket, "create_connection", _guarded_create_connection)


# --------------------------------------------------------------------------
# ad_enum —— 目录枚举（LDAP 匿名绑定信号）
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ad_enum_deep_positive_ldap_anonymous_enumeration():
    """匿名绑定可读 rootDSE ⇒ 目录结构暴露，并枚举出用户/组/计算机/信任/域策略。"""
    conn = _FakeLDAPConn(
        users=[_svc_asrep_entry(), _svc_orphan_entry()],
        groups=[_domain_admins_entry()],
        computers=[_filesrv_entry()],
        trusts=[_trust_entry()],
        domain=[_domain_entry()],
    )
    engine = ADEnumEngine(ldap_factory=lambda host, port, timeout: conn)

    findings = await engine.scan(
        TARGET, session=None, authorities=AUTHORITIES, query_delay=0
    )
    by_method = _by_method(findings)

    # 匿名绑定信号：rootDSE 的 defaultNamingContext 被读出来（未做任何认证尝试）
    assert "LDAP-ROOTDSE" in by_method, [f.get("method") for f in findings]
    rootdse = by_method["LDAP-ROOTDSE"][0]
    assert rootdse["naming_context"] == NAMING, rootdse
    assert rootdse["url"].startswith("ldap://dc.corp.local:389/"), rootdse
    assert rootdse["type"] == "active_directory", rootdse
    assert rootdse["method"] == "LDAP-ROOTDSE", rootdse
    assert rootdse["description"].strip(), rootdse
    # schema 事实：纯枚举类 finding 不带 evidence / payload
    assert "evidence" not in rootdse, rootdse
    assert "payload" not in rootdse, rootdse

    # 目录对象枚举信号
    user_findings = by_method["LDAP-USERS"]
    assert any(
        "DONT_REQ_PREAUTH / AS-REP roastable" in f["description"] for f in user_findings
    ), user_findings
    assert any(
        "service principal present / Kerberoastable" in f["description"]
        for f in user_findings
    ), user_findings
    group_findings = by_method["LDAP-GROUPS"]
    assert any("privileged group" in f["description"] for f in group_findings), group_findings
    computer_findings = by_method["LDAP-COMPUTERS"]
    assert any(
        "TRUSTED_FOR_DELEGATION" in f["description"] for f in computer_findings
    ), computer_findings
    trust_findings = by_method["LDAP-TRUSTS"]
    assert any(
        "domain trust readable" in f["description"] for f in trust_findings
    ), trust_findings

    # 域对象（机器账号配额 + 口令策略）
    quota = by_method["LDAP-MACHINE-ACCOUNT-QUOTA"][0]
    assert quota["quota"] == "10", quota
    assert quota["description"].startswith("ms-DS-MachineAccountQuota="), quota
    assert quota["url"].startswith("ldap://dc.corp.local:389/"), quota

    # 攻击路径正例（带 evidence / severity / attack_path）
    asrep = by_method["AD-PATH-ASREP"][0]
    _deep_positive(
        _with_payload(asrep),
        "active_directory",
        ["DONT_REQ_PREAUTH 置位", "userAccountControl = 0x400000", "未做任何认证尝试"],
        payload_sub="T1558.004",
    )
    assert asrep["severity"] == "Critical", asrep
    assert asrep["attack_path"]["technique"] == "T1558.004", asrep
    assert asrep["recommendation"].strip(), asrep
    assert asrep["url"].startswith("ldap://dc.corp.local:389/"), asrep

    # 零新增流量：users/groups/computers/trusts + domain 各一次 = 5 次 search
    assert len(conn.searches) == 5, conn.searches
    assert conn.unbound is True


# --------------------------------------------------------------------------
# ad_enum —— AD 攻击路径：Kerberos  roasting
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ad_enum_deep_positive_ad_attack_path_kerberos_roasting():
    """AS-REP roastable / Kerberoastable，且主体在 Domain Admins ⇒ Critical。"""
    conn = _FakeLDAPConn(
        users=[_svc_asrep_entry()],
        groups=[_domain_admins_entry()],
    )
    engine = ADEnumEngine(ldap_factory=lambda host, port, timeout: conn)

    findings = await engine.scan(
        TARGET, session=None, authorities=AUTHORITIES, query_delay=0
    )
    by_method = _by_method(findings)

    asrep = by_method["AD-PATH-ASREP"][0]
    _deep_positive(
        _with_payload(asrep),
        "active_directory",
        ["DONT_REQ_PREAUTH 置位", "ACCOUNTDISABLE 未置位", "未做任何认证尝试"],
        payload_sub="T1558.004",
    )
    assert asrep["severity"] == "Critical", asrep
    assert asrep["title"].strip(), asrep
    assert "特权组" in asrep["evidence"], asrep
    assert asrep["attack_path"]["technique"] == "T1558.004", asrep
    assert asrep["attack_path"]["nodes"], asrep
    assert asrep["attack_path"]["edges"][0]["technique"] == "T1558.004", asrep

    kerberoast = by_method["AD-PATH-KERBEROAST"][0]
    _deep_positive(
        _with_payload(kerberoast),
        "active_directory",
        ["servicePrincipalName 非空", "未做任何认证尝试"],
        payload_sub="T1558.003",
    )
    assert kerberoast["severity"] == "Critical", kerberoast
    assert kerberoast["attack_path"]["technique"] == "T1558.003", kerberoast
    assert kerberoast["method"] == "AD-PATH-KERBEROAST", kerberoast


# --------------------------------------------------------------------------
# ad_enum —— AD 攻击路径：委派滥用 + SID 历史注入
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ad_enum_deep_positive_ad_attack_path_delegation_and_sidhistory():
    """无约束委派 / 协议转换 / sIDHistory 跨域 SID 注入三条攻击路径。"""
    conn = _FakeLDAPConn(
        users=[_svc_migrated_entry()],
        computers=[_filesrv_entry(), _web01_entry()],
    )
    engine = ADEnumEngine(ldap_factory=lambda host, port, timeout: conn)

    findings = await engine.scan(
        TARGET, session=None, authorities=AUTHORITIES, query_delay=0
    )
    by_method = _by_method(findings)

    deleg = by_method["AD-PATH-UNCONSTRAINED-DELEG"][0]
    _deep_positive(
        _with_payload(deleg),
        "active_directory",
        ["TRUSTED_FOR_DELEGATION 置位", "NOT_DELEGATED 未置位", "未做任何认证尝试"],
        payload_sub="T1558",
    )
    assert deleg["severity"] == "High", deleg
    assert deleg["attack_path"]["technique"] == "T1558", deleg

    proto = by_method["AD-PATH-PROTOCOL-TRANSITION"][0]
    _deep_positive(
        _with_payload(proto),
        "active_directory",
        [
            "TRUSTED_TO_AUTH_FOR_DELEGATION 与 TRUSTED_FOR_DELEGATION 同时置位",
            "未做任何认证尝试",
        ],
        payload_sub="T1134.001",
    )
    assert proto["severity"] == "Critical", proto
    assert proto["attack_path"]["technique"] == "T1134.001", proto

    sid = by_method["AD-PATH-SIDHISTORY"][0]
    _deep_positive(
        _with_payload(sid),
        "active_directory",
        ["sIDHistory 属性非空", "未做任何认证尝试"],
        payload_sub="T1134.005",
    )
    assert sid["severity"] == "High", sid
    assert sid["attack_path"]["technique"] == "T1134.005", sid
    assert sid["method"] == "AD-PATH-SIDHISTORY", sid


# --------------------------------------------------------------------------
# ad_enum —— AD 攻击路径：弱口令策略 / LAPS 缺失 / krbtgt 陈旧 / ACL 残留
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ad_enum_deep_positive_ad_attack_path_password_policy_and_laps():
    """域口令策略（永不锁定）、LAPS 缺失、krbtgt 口令陈旧、adminCount 残留。"""
    conn = _FakeLDAPConn(
        users=[_krbtgt_entry(), _svc_orphan_entry()],
        computers=[_filesrv_entry()],
        domain=[_domain_entry()],
    )
    engine = ADEnumEngine(ldap_factory=lambda host, port, timeout: conn)

    findings = await engine.scan(
        TARGET, session=None, authorities=AUTHORITIES, query_delay=0
    )
    by_method = _by_method(findings)

    policy = by_method["AD-PATH-WEAK-PASSWORD-POLICY"][0]
    _deep_positive(
        _with_payload(policy),
        "active_directory",
        [
            "lockoutThreshold = 0",
            "永不",
            "minPwdLength = 4",
            "未做任何认证尝试",
        ],
        payload_sub="T1110.003",
    )
    assert policy["severity"] == "Medium", policy
    assert policy["attack_path"]["technique"] == "T1110.003", policy

    laps = by_method["AD-PATH-LAPS-MISSING"][0]
    _deep_positive(
        _with_payload(laps),
        "active_directory",
        [
            "ms-Mcs-AdmPwd 与 msLAPS-Password 均未取回",
            "不是域控",
            "未做任何认证尝试",
        ],
        payload_sub="T1078.003",
    )
    assert laps["severity"] == "Medium", laps
    assert laps["attack_path"]["technique"] == "T1078.003", laps

    stale = by_method["AD-PATH-KRBTGT-STALE"][0]
    _deep_positive(
        _with_payload(stale),
        "active_directory",
        ["pwdLastSet", "180 天", "未做任何认证尝试"],
        payload_sub="T1558.001",
    )
    assert stale["severity"] == "Medium", stale
    assert stale["attack_path"]["technique"] == "T1558.001", stale

    orphan = by_method["AD-PATH-ADMINCOUNT-ORPHAN"][0]
    _deep_positive(
        _with_payload(orphan),
        "active_directory",
        ["adminCount = 1", "未做任何认证尝试"],
        payload_sub="T1098",
    )
    assert orphan["severity"] == "Medium", orphan
    assert orphan["attack_path"]["technique"] == "T1098", orphan


# --------------------------------------------------------------------------
# ad_enum —— SMB null session（横向移动信号）
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ad_enum_deep_positive_smb_null_session_signal():
    """SMB 空凭据登录成功 ⇒ null session 可读共享（横向移动信号）。"""
    conn = _FakeLDAPConn(users=[_svc_asrep_entry()])
    smb_conn = _FakeSMBConn()
    engine = ADEnumEngine(
        ldap_factory=lambda host, port, timeout: conn,
        smb_factory=lambda host, server, sess_port=445, timeout=10: smb_conn,
    )

    findings = await engine.scan(
        TARGET,
        session=None,
        authorities=AUTHORITIES,
        query_delay=0,
        smb=True,
    )
    by_method = _by_method(findings)

    smb_findings = by_method["SMB-NULL-SESSION"]
    assert smb_findings, [f.get("method") for f in findings]
    smb_finding = smb_findings[0]
    assert smb_finding["url"].startswith("smb://dc.corp.local:445/"), smb_finding
    assert smb_finding["type"] == "active_directory", smb_finding
    assert smb_finding["method"] == "SMB-NULL-SESSION", smb_finding
    assert smb_finding["description"] == "SMB null session accepted", smb_finding
    assert "IPC$" in smb_finding["shares"] and "C$" in smb_finding["shares"], smb_finding
    # 空凭据 ⇒ null session
    assert smb_conn.login_calls == [("", "")], smb_conn.login_calls
    assert smb_conn.closed is True
    # schema 事实：SMB null session finding 不带 evidence / payload
    assert "evidence" not in smb_finding, smb_finding
    assert "payload" not in smb_finding, smb_finding

    # 同一次扫描里 LDAP 侧的攻击路径正例（Kerberoastable）
    kerberoast = by_method["AD-PATH-KERBEROAST"][0]
    _deep_positive(
        _with_payload(kerberoast),
        "active_directory",
        ["servicePrincipalName 非空", "未做任何认证尝试"],
        payload_sub="T1558.003",
    )
    assert kerberoast["severity"] == "High", kerberoast


# --------------------------------------------------------------------------
# ad_enum —— referral（子域命名上下文）追踪
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ad_enum_deep_positive_ldap_referral_naming_context():
    """rootDSE 指向子域命名上下文（referral）⇒ 全量 finding 都挂在该 NC 上。"""
    conn = _FakeLDAPConn(
        naming=CHILD_NAMING,
        users=[
            _entry(
                {
                    "distinguishedName": "CN=svc_referral,OU=Users,DC=eu,DC=corp,DC=local",
                    "sAMAccountName": "svc_referral",
                    "userAccountControl": 0x400000,
                    "adminCount": 0,
                }
            )
        ],
    )
    engine = ADEnumEngine(ldap_factory=lambda host, port, timeout: conn)

    findings = await engine.scan(
        TARGET, session=None, authorities=AUTHORITIES, query_delay=0
    )
    by_method = _by_method(findings)

    rootdse = by_method["LDAP-ROOTDSE"][0]
    assert rootdse["naming_context"] == CHILD_NAMING, rootdse
    assert rootdse["parameter"] == CHILD_NAMING, rootdse
    assert rootdse["naming_context"] != NAMING, rootdse
    # referral 之后的所有 LDAP 查询都以该命名上下文为 base
    assert all(s["base"] == CHILD_NAMING for s in conn.searches), conn.searches

    asrep = by_method["AD-PATH-ASREP"][0]
    _deep_positive(
        _with_payload(asrep),
        "active_directory",
        ["DONT_REQ_PREAUTH 置位", "未做任何认证尝试"],
        payload_sub="T1558.004",
    )
    assert asrep["severity"] == "High", asrep
    assert asrep["attack_path"]["technique"] == "T1558.004", asrep


# --------------------------------------------------------------------------
# phishing_domain —— 同形字 / punycode / 打字错误
# --------------------------------------------------------------------------

APPLE_HOMOGLYPH = "https://appl\u0435.com/login"
APPLE_PUNYCODE = "https://xn--appl-y4d.com/"
MICROSOFT_TYPOSQUAT = "https://microsft.com/"


@pytest.mark.asyncio
async def test_phishing_domain_deep_positive_homoglyph_apple():
    """西里尔 U+0435 冒充拉丁 e ⇒ 同形字仿冒 Apple。"""
    engine = PhishingDomainEngine()

    findings = await engine.scan(APPLE_HOMOGLYPH, session=None)

    assert len(findings) == 1, findings
    finding = findings[0]
    _deep_positive(
        _with_payload(finding),
        "homoglyph",
        [
            "U+0435 CYRILLIC SMALL LETTER IE -> U+0065 LATIN SMALL LETTER E",
            "编辑距离 0",
        ],
        payload_sub="Apple",
    )
    assert finding["url"] == APPLE_HOMOGLYPH, finding
    assert finding["method"] == "STATIC", finding
    assert finding["type"] == "钓鱼域名仿冒-homoglyph-apple", finding
    assert finding["severity"] == "High", finding
    assert finding["confidence"] == "high", finding
    assert finding["impersonated_brand"] == "apple", finding
    assert finding["brand_name"] == "Apple", finding
    assert finding["match_kind"] == "homoglyph", finding
    assert finding["match_label"] == "appl\u0435", finding
    assert finding["match_distance"] == 0, finding
    assert finding["host"] == "appl\u0435.com", finding
    assert finding["substitutions"], finding
    assert finding["substitutions"][0]["from_codepoint"] == "U+0435", finding
    assert finding["recommendation"].strip(), finding


@pytest.mark.asyncio
async def test_phishing_domain_deep_positive_punycode_apple():
    """ACE 标签 xn--appl-y4d ⇒ punycode 伪装 Apple。"""
    engine = PhishingDomainEngine()

    findings = await engine.scan(APPLE_PUNYCODE, session=None)

    assert len(findings) == 1, findings
    finding = findings[0]
    _deep_positive(
        _with_payload(finding),
        "punycode",
        ["punycode", "xn--appl-y4d", "U+0435 CYRILLIC SMALL LETTER IE"],
        payload_sub="Apple",
    )
    assert finding["url"] == APPLE_PUNYCODE, finding
    assert finding["type"] == "钓鱼域名仿冒-punycode-apple", finding
    assert finding["severity"] == "High", finding
    assert finding["confidence"] == "high", finding
    assert finding["match_kind"] == "punycode", finding
    assert finding["match_label"] == "xn--appl-y4d", finding
    assert finding["match_distance"] == 0, finding
    assert finding["recommendation"].strip(), finding


@pytest.mark.asyncio
async def test_phishing_domain_deep_positive_typosquat_microsoft():
    """microsft（少一个 o）⇒ 打字错误仿冒 Microsoft。"""
    engine = PhishingDomainEngine()

    findings = await engine.scan(MICROSOFT_TYPOSQUAT, session=None)

    assert len(findings) == 1, findings
    finding = findings[0]
    _deep_positive(
        _with_payload(finding),
        "typosquat",
        ["打字错误仿冒", "编辑距离 1", "U+006F"],
        payload_sub="Microsoft",
    )
    assert finding["url"] == MICROSOFT_TYPOSQUAT, finding
    assert finding["type"] == "钓鱼域名仿冒-typosquat-microsoft", finding
    assert finding["severity"] == "Medium", finding
    assert finding["confidence"] == "medium", finding
    assert finding["match_kind"] == "typosquat", finding
    assert finding["match_label"] == "microsft", finding
    assert finding["match_distance"] == 1, finding
    assert finding["recommendation"].strip(), finding


@pytest.mark.asyncio
async def test_phishing_domain_deep_negative_control_genuine_brands():
    """负例：正品域名 / 普通域名**不**被误报（防止把仿冒判定做成万能告警）。"""
    engine = PhishingDomainEngine()

    for target in (
        "https://microsoft.com/",
        "https://www.apple.com/",
        "https://example.com/",
        "https://login.microsoftonline.com/",
    ):
        findings = await engine.scan(target, session=None)
        assert findings == [], (target, findings)
