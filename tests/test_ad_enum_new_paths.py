# -*- coding: utf-8 -*-
"""本单新增的 AD 攻击路径（只读、纯计算）守卫。

覆盖 5 个新增判据的正例与反例：
  * AD-PATH-WEAK-PASSWORD-POLICY（lockoutThreshold == 0）
  * AD-PATH-SIDHISTORY（sIDHistory 非空）
  * AD-PATH-LAPS-MISSING（computers 既无 ms-Mcs-AdmPwd 也无 msLAPS-Password 且非 DC）
  * AD-PATH-KRBTGT-STALE（krbtgt 的 pwdLastSet 距今 > 180 天）
  * AD-PATH-UNCONSTRAINED-DELEG（已存在，只验证"复用不重复实现"）

⛔ 铁律：零新增网络流量 / 零认证 / 零票据。因此本文件还钉住三件事：
  1. 一次 scan 的 search() 次数仍是 5（4 条常规查询 + 1 次 domain 对象查询，
     后者与 ms-DS-MachineAccountQuota 共用**同一次** search）；
  2. domain 查询真的把 lockoutThreshold 等策略属性写进了 attributes；
  3. ad_attack_path.py 不含 socket/requests/httpx/ldap3/impacket/subprocess。

⚠️ 反面口径（缺属性不得当成命中）是本文件的核心：
  属性缺失必须**不判定**，并汇总成一条 debug —— 不是"读到 0 就当永不锁定"。
"""
from __future__ import annotations

import ast
import asyncio
import io
import logging
import types
from pathlib import Path

import pytest

import vulnclaw.engines.ad_enum_engine as ad_mod
from vulnclaw.engines.ad_attack_path import (
    FILETIME_EPOCH_OFFSET_SECONDS,
    KRBTGT_STALE_DAYS,
    LAPS_ATTRIBUTES,
    PATH_METHODS,
    analyze_ad_attack_paths,
    missing_attribute_report,
)

SOURCE = Path(__file__).resolve().parents[1] / "src" / "vulnclaw" / "engines" / "ad_attack_path.py"
NAMING = "DC=corp,DC=local"
TARGET = "127.0.0.1"
AUTH = ["ldap://127.0.0.1:389/"]
NOW = 1_700_000_000.0          # 固定基准：2023-11-14T22:13:20Z，避免测试随时钟漂移
USERS_FLT = ad_mod._DEFAULT_QUERIES[0][1]
COMPUTERS_FLT = ad_mod._DEFAULT_QUERIES[2][1]
DOMAIN_FLT = next(q[1] for q in ad_mod._DEFAULT_QUERIES if q[0] == "domain")


def _filetime(unix_seconds: float) -> int:
    """Unix 秒转 FILETIME（1601 基准、100ns 一个 tick）。"""
    return int((unix_seconds + FILETIME_EPOCH_OFFSET_SECONDS) * 10_000_000)


def _days_ago(days: float) -> int:
    return _filetime(NOW - days * 86400)


def _user(**over):
    """引擎摊平出来的用户主体事实（与 _collect_principal 同构）。"""
    base = {
        "dn": "CN=Alice,DC=corp,DC=local",
        "sam": "alice",
        "kind": "user",
        "uac": 0x0200,
        "spn": False,
        "admin_count": 0,
        "sid_history": 0,
        "pwd_last_set": None,
        "enc_types": None,
        "last_logon": None,
        "laps": None,
        "os": None,
        "is_dc": False,
        "gmsa": False,
        "gmsa_membership": None,
    }
    base.update(over)
    return base


def _computer(**over):
    base = _user(dn="CN=WS01,DC=corp,DC=local", sam="WS01$", kind="computer", uac=0x1000)
    base.update(over)
    return base


def _domain(**over):
    base = {"dn": NAMING, "lockout_threshold": 0}
    base.update(over)
    return base


def _methods(paths):
    return [p["method"] for p in paths]


# --------------------------------------------------------------------------- #
# 判据 1：弱口令策略（lockoutThreshold == 0）
# --------------------------------------------------------------------------- #
def test_weak_password_policy_hits_when_lockout_threshold_is_zero():
    paths = analyze_ad_attack_paths([], {}, _domain(lockout_threshold=0), NOW)
    hits = [p for p in paths if p["method"] == "AD-PATH-WEAK-PASSWORD-POLICY"]
    assert len(hits) == 1, _methods(paths)
    hit = hits[0]
    assert hit["severity"] == "Medium"
    assert hit["dn"] == NAMING
    assert "永不" in hit["description"] or "无限次" in hit["description"]
    assert "未做任何认证尝试" in hit["evidence"], "evidence 必须带 _HONESTY 声明"


def test_weak_password_policy_silent_when_threshold_is_five():
    """反例：lockoutThreshold=5 表示有锁定，不得报。"""
    assert "AD-PATH-WEAK-PASSWORD-POLICY" not in _methods(
        analyze_ad_attack_paths([], {}, _domain(lockout_threshold=5), NOW)
    )


def test_weak_password_policy_silent_when_attribute_missing():
    """反例：属性缺失表示不判定（不是当成 0），且 debug 报告点名。"""
    paths = analyze_ad_attack_paths([], {}, _domain(lockout_threshold=None), NOW)
    assert "AD-PATH-WEAK-PASSWORD-POLICY" not in _methods(paths)
    notes = missing_attribute_report([], _domain(lockout_threshold=None))
    assert any("lockoutThreshold" in note for note in notes), notes


def test_weak_password_policy_ignores_bad_value():
    """坏值 / 空串不得崩，也不得判成命中。"""
    for bad in ("", "abc", None, []):
        assert "AD-PATH-WEAK-PASSWORD-POLICY" not in _methods(
            analyze_ad_attack_paths([], {}, _domain(lockout_threshold=bad), NOW)
        )


def test_weak_password_policy_no_domain_no_path():
    """调用方没给 domain（例如只跑了部分查询）就不判定。"""
    assert analyze_ad_attack_paths([_user()], {}, None, NOW) == []


# --------------------------------------------------------------------------- #
# 判据 2：sIDHistory
# --------------------------------------------------------------------------- #
def test_sid_history_hits_when_non_empty():
    paths = analyze_ad_attack_paths([_user(sid_history=2)], {}, None, NOW)
    hits = [p for p in paths if p["method"] == "AD-PATH-SIDHISTORY"]
    assert len(hits) == 1, _methods(paths)
    assert hits[0]["severity"] == "High"
    assert "sIDHistory" in hits[0]["evidence"]
    assert "未做任何认证尝试" in hits[0]["evidence"]


def test_sid_history_silent_when_empty():
    """反例：属性取到了但为空列表，说明明确没有，不报。"""
    assert "AD-PATH-SIDHISTORY" not in _methods(
        analyze_ad_attack_paths([_user(sid_history=0)], {}, None, NOW)
    )


def test_sid_history_silent_when_attribute_missing():
    """反例：属性缺失（None）就不判定，并出现在 debug 报告里。"""
    paths = analyze_ad_attack_paths([_user(sid_history=None)], {}, None, NOW)
    assert "AD-PATH-SIDHISTORY" not in _methods(paths)
    notes = missing_attribute_report([_user(sid_history=None)], None)
    assert any("sIDHistory" in note for note in notes), notes

# --------------------------------------------------------------------------- #
# 判据 3：LAPS 缺失
# --------------------------------------------------------------------------- #
def test_laps_missing_hits_on_plain_server():
    paths = analyze_ad_attack_paths(
        [_computer(laps=False, os="Windows Server 2019")], {}, None, NOW
    )
    hits = [p for p in paths if p["method"] == "AD-PATH-LAPS-MISSING"]
    assert len(hits) == 1, _methods(paths)
    assert hits[0]["severity"] == "Medium", "Server 操作系统应升级为 Medium"
    assert "ms-Mcs-AdmPwd" in hits[0]["evidence"] and "msLAPS-Password" in hits[0]["evidence"]
    assert "未做任何认证尝试" in hits[0]["evidence"]


def test_laps_missing_downgrades_to_low_for_client_os():
    paths = analyze_ad_attack_paths(
        [_computer(laps=False, os="Windows 11 Enterprise")], {}, None, NOW
    )
    hits = [p for p in paths if p["method"] == "AD-PATH-LAPS-MISSING"]
    assert hits and hits[0]["severity"] == "Low", hits


@pytest.mark.parametrize(
    "over, why",
    [
        ({"laps": True}, "已部署 LAPS 必须不报"),
        ({"laps": None}, "属性没请求/读不到即未知，不报"),
    ],
)
def test_laps_missing_silent(over, why):
    assert "AD-PATH-LAPS-MISSING" not in _methods(
        analyze_ad_attack_paths([_computer(**over)], {}, None, NOW)
    ), why


def test_laps_missing_skips_domain_controller():
    """反例：域控（UAC 的 SERVER_TRUST_ACCOUNT 位）不参与 LAPS 判定。"""
    assert "AD-PATH-LAPS-MISSING" not in _methods(
        analyze_ad_attack_paths(
            [_computer(laps=False, uac=0x2000, os="Windows Server 2022")], {}, None, NOW
        )
    )


def test_laps_missing_skips_domain_controller_by_dn():
    """域控的第二种证据：DN 落在 OU=Domain Controllers 下。"""
    assert "AD-PATH-LAPS-MISSING" not in _methods(
        analyze_ad_attack_paths(
            [
                _computer(
                    dn="CN=DC01,OU=Domain Controllers,DC=corp,DC=local",
                    laps=False,
                    os="Windows Server 2022",
                )
            ],
            {},
            None,
            NOW,
        )
    )


def test_laps_missing_skips_gmsa():
    """反例：gMSA（不是真机器账户）不需要 LAPS。"""
    assert "AD-PATH-LAPS-MISSING" not in _methods(
        analyze_ad_attack_paths(
            [_computer(laps=False, gmsa=True, sam="svc-gmsa$", os="Windows Server")],
            {},
            None,
            NOW,
        )
    )


def test_laps_missing_report_mentions_laps_attributes():
    notes = missing_attribute_report([_computer(laps=None)], None)
    assert any(LAPS_ATTRIBUTES[0] in note for note in notes), notes


# --------------------------------------------------------------------------- #
# 判据 4：krbtgt 口令陈旧（FILETIME / 1601 基准）
# --------------------------------------------------------------------------- #
def _krbtgt(pwd_last_set, **over):
    return _user(
        dn="CN=krbtgt,CN=Users,DC=corp,DC=local",
        sam="krbtgt",
        pwd_last_set=pwd_last_set,
        **over,
    )


def test_krbtgt_stale_hits_when_older_than_threshold():
    paths = analyze_ad_attack_paths([_krbtgt(_days_ago(KRBTGT_STALE_DAYS + 40))], {}, None, NOW)
    hits = [p for p in paths if p["method"] == "AD-PATH-KRBTGT-STALE"]
    assert len(hits) == 1, _methods(paths)
    assert hits[0]["severity"] == "Medium"
    assert "pwdLastSet" in hits[0]["evidence"]
    assert "未做任何认证尝试" in hits[0]["evidence"]


def test_krbtgt_stale_silent_when_password_is_fresh():
    """反例：口令刚改过（10 天）不报。

    这条与上面的正例必须**同时**绿 —— 漏算 1601 基准会把时间抬到 30000 年后，
    于是恰好漏报；把秒当 tick 又会全部误报。两条合起来才钉得住换算。
    """
    assert "AD-PATH-KRBTGT-STALE" not in _methods(
        analyze_ad_attack_paths([_krbtgt(_days_ago(10))], {}, None, NOW)
    )


@pytest.mark.parametrize("value", [0, 0x7FFFFFFFFFFFFFFF, None, "not-a-timestamp", -5])
def test_krbtgt_stale_silent_on_sentinel_or_bad_value(value):
    """哨兵值（永不过期）/ 0 / 坏值都不判定（不得瞎换算）。"""
    assert "AD-PATH-KRBTGT-STALE" not in _methods(
        analyze_ad_attack_paths([_krbtgt(value)], {}, None, NOW)
    )


def test_krbtgt_stale_silent_without_time_reference():
    """基准时间缺失就不判定（ad_attack_path 不读系统时钟，必须由调用方给）。"""
    assert "AD-PATH-KRBTGT-STALE" not in _methods(
        analyze_ad_attack_paths([_krbtgt(_days_ago(400))], {}, None, None)
    )


def test_krbtgt_report_points_at_missing_or_bad_pwdlastset():
    notes = missing_attribute_report([_krbtgt(None)], None)
    assert any("krbtgt" in note and "pwdLastSet" in note for note in notes), notes
    notes_bad = missing_attribute_report([_krbtgt(0)], None)
    assert any("不可换算" in note for note in notes_bad), notes_bad


def test_non_krbtgt_accounts_never_produce_krbtgt_path():
    """反例：普通账户口令再老也不得触发 krbtgt 判据。"""
    assert "AD-PATH-KRBTGT-STALE" not in _methods(
        analyze_ad_attack_paths([_user(pwd_last_set=_days_ago(400))], {}, None, NOW)
    )


# --------------------------------------------------------------------------- #
# 判据 5：无约束委派复用（不重复实现）
# --------------------------------------------------------------------------- #
def test_unconstrained_delegation_is_reused_not_duplicated():
    paths = analyze_ad_attack_paths([_computer(uac=0x00080000)], {}, None, NOW)
    deleg = [p for p in paths if p["method"] == "AD-PATH-UNCONSTRAINED-DELEG"]
    assert len(deleg) == 1, "无约束委派必须复用既有实现，且每次分析只产出一条"
    assert PATH_METHODS.count("AD-PATH-UNCONSTRAINED-DELEG") == 1


def test_path_methods_contains_all_new_methods_once():
    for method in (
        "AD-PATH-WEAK-PASSWORD-POLICY",
        "AD-PATH-SIDHISTORY",
        "AD-PATH-LAPS-MISSING",
        "AD-PATH-KRBTGT-STALE",
    ):
        assert PATH_METHODS.count(method) == 1, method


def test_clean_fixtures_produce_no_path():
    """反向对照：全部属性齐备且安全即零路径。"""
    assert analyze_ad_attack_paths(
        [
            _user(sid_history=0, pwd_last_set=_days_ago(5)),
            _computer(laps=True, os="Windows Server 2022"),
        ],
        {},
        _domain(lockout_threshold=5),
        NOW,
    ) == []

# --------------------------------------------------------------------------- #
# 引擎接线：属性真的被请求、search 次数不变、缺属性有 debug 留痕
# --------------------------------------------------------------------------- #
class _FakeConn:
    """记录型 fake 连接：searches 是"有没有真查/查了几次"的唯一证据。"""

    def __init__(self, naming=NAMING, entries_by_needle=None):
        self.searches: list = []
        self.entries: list = []
        self.server = types.SimpleNamespace(
            info=types.SimpleNamespace(other={"defaultNamingContext": [naming]})
        )
        self.entries_by_needle = entries_by_needle or {}

    def bind(self):
        return True

    def search(self, base, flt, attributes=None, paged_size=None):
        self.searches.append((base, flt, tuple(attributes or ())))
        self.entries = []
        haystack = f"{flt} {attributes}"
        for needle, entries in self.entries_by_needle.items():
            if needle in haystack:
                self.entries = list(entries)
                break
        return True

    def unbind(self):
        return True


def _entry(**attrs):
    return types.SimpleNamespace(entry_attributes_as_dict=attrs)


def _scan(conn, monkeypatch):
    monkeypatch.setattr(ad_mod, "parse_scope", lambda *a, **k: [])
    return asyncio.run(
        ad_mod.ADEnumEngine(ldap_factory=lambda *a: conn).scan(
            TARGET, None, authorities=AUTH
        )
    )


def _domain_entry(**over):
    attrs = {
        "distinguishedName": NAMING,
        "lockoutThreshold": ["0"],
        "lockoutDuration": ["30"],
        "minPwdLength": ["4"],
        "maxPwdAge": ["-9223372036854775808"],
        "ms-DS-MachineAccountQuota": ["10"],
    }
    attrs.update(over)
    return _entry(**attrs)


def test_domain_query_requests_policy_attributes(monkeypatch):
    """domain 的 4 个策略属性必须真的进 attributes（否则只是声明）。"""
    conn = _FakeConn(entries_by_needle={"domainDNS": [_domain_entry()]})
    _scan(conn, monkeypatch)
    domain_searches = [s for s in conn.searches if s[1] == DOMAIN_FLT]
    assert len(domain_searches) == 1, f"domain 查询应恰好一次，实际 {conn.searches}"
    attrs = set(domain_searches[0][2])
    for name in ("lockoutThreshold", "lockoutDuration", "minPwdLength", "maxPwdAge"):
        assert name in attrs, f"domain 查询没请求 {name}；实际 {sorted(attrs)}"


def test_users_and_computers_queries_request_new_attributes():
    by_kind = {q[0]: set(q[2]) for q in ad_mod._DEFAULT_QUERIES}
    for name in ("sIDHistory", "msDS-SupportedEncryptionTypes", "lastLogonTimestamp",
                 "pwdLastSet", "userAccountControl"):
        assert name in by_kind["users"], f"users 查询缺 {name}"
    for name in ("ms-Mcs-AdmPwd", "msLAPS-Password", "msDS-GroupMSAMembership",
                 "userAccountControl", "operatingSystem", "objectClass"):
        assert name in by_kind["computers"], f"computers 查询缺 {name}"


def test_search_count_stays_five_zero_new_traffic(monkeypatch):
    """零新增流量：一次 scan 仍是 5 次 search（4 条查询 + 1 次 domain 对象）。"""
    conn = _FakeConn(entries_by_needle={"domainDNS": [_domain_entry()]})
    _scan(conn, monkeypatch)
    assert len(conn.searches) == 5, (
        f"search() 次数变了（实际 {len(conn.searches)}）即违反零新增流量铁律："
        f"{[s[1] for s in conn.searches]}"
    )
    assert not [s for s in conn.searches if s[1] == DOMAIN_FLT][1:], (
        "domain 对象被查了两次（配额与策略各一次）即多了一个 LDAP 请求"
    )


def test_engine_wires_new_paths_end_to_end(monkeypatch):
    """真的跑 scan：三个新判据都能从 LDAP 条目走到 finding。"""
    users = [
        _entry(
            distinguishedName="CN=migrated,DC=corp,DC=local",
            sAMAccountName="migrated",
            userAccountControl=["512"],
            sIDHistory=["S-1-5-21-11-22-33-1100"],
        )
    ]
    computers = [
        _entry(
            distinguishedName="CN=WS01,DC=corp,DC=local",
            sAMAccountName="WS01$",
            operatingSystem=["Windows Server 2019"],
            userAccountControl=["4096"],
            objectClass=["top", "person", "organizationalPerson", "user", "computer"],
        )
    ]
    conn = _FakeConn(
        entries_by_needle={
            USERS_FLT: users,
            COMPUTERS_FLT: computers,
            "domainDNS": [_domain_entry()],
        }
    )
    findings = _scan(conn, monkeypatch)
    methods = {f["method"] for f in findings}
    assert "AD-PATH-SIDHISTORY" in methods, methods
    assert "AD-PATH-LAPS-MISSING" in methods, methods
    assert "AD-PATH-WEAK-PASSWORD-POLICY" in methods, methods
    for finding in findings:
        if str(finding["method"]).startswith("AD-PATH-"):
            assert "未做任何认证尝试" in finding["evidence"], finding["method"]


def test_missing_attributes_emit_one_debug_line(monkeypatch):
    """属性缺失要留一条可查的 debug（"没取到"不等于"没问题"）。"""
    from vulnclaw.core.logger import logger as vlog

    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    handler.setLevel(logging.DEBUG)
    vlog.addHandler(handler)
    old_level = vlog.level
    # 2026-11-19：别的测试模块在 import 期调用了 `logging.disable(logging.INFO)`，
    # 那是**全局**闸门（root.manager.disable），单靠 logger 级 DEBUG 依然被吞 ⇒
    # 本用例在整包顺序下会假红（单跑却通过）。这里同保存/恢复全局闸门。
    _old_disable = logging.root.manager.disable
    logging.disable(logging.NOTSET)
    vlog.setLevel(logging.DEBUG)
    try:
        conn = _FakeConn(
            entries_by_needle={
                USERS_FLT: [
                    _entry(
                        distinguishedName="CN=a,DC=corp,DC=local",
                        sAMAccountName="a",
                        userAccountControl=["512"],
                    )
                ],
                "domainDNS": [_entry(distinguishedName=NAMING)],
            }
        )
        _scan(conn, monkeypatch)
    finally:
        vlog.removeHandler(handler)
        vlog.setLevel(old_level)
        logging.disable(_old_disable)
    text = buf.getvalue()
    assert "属性缺失" in text, f"缺属性没有 debug 留痕：{text!r}"
    assert "lockoutThreshold" in text, text


# --------------------------------------------------------------------------- #
# 纯计算守卫：ad_attack_path.py 不得引入任何网络/进程库
# --------------------------------------------------------------------------- #
BANNED_IMPORTS = (
    "socket", "requests", "httpx", "ldap3", "impacket", "subprocess",
    "asyncio", "urllib", "http", "aiohttp", "paramiko", "ssl", "telnetlib",
)


def test_attack_path_module_has_no_network_imports():
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found += [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            found.append(node.module or "")
    bad = [name for name in found if name.split(".")[0] in BANNED_IMPORTS]
    assert not bad, f"ad_attack_path.py 引入了 {bad}，不再是纯计算模块"
    allowed = {"typing", "__future__"}
    unexpected = [name for name in found if name.split(".")[0] not in allowed]
    assert not unexpected, f"ad_attack_path.py 只允许 typing/__future__，实际 {unexpected}"


def test_attack_path_module_source_has_no_network_calls():
    """第二层：连"函数体里偷偷调用"的网络 API 也钉住（只看 import 会漏）。"""
    text = SOURCE.read_text(encoding="utf-8")
    for token in ("socket.", "requests.", "httpx.", "ldap3.", "subprocess.", "urllib."):
        assert token not in text, f"ad_attack_path.py 出现了 {token}"
