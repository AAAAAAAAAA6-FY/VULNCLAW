"""`ADEnumEngine` 守卫。

⛔ 设计原则（与 `tests/test_re_static_guard.py` 同）：
**每条断言都必须能因正确的理由失败。**
反面教材是本文件的前身 —— 它用**手写 dict** 喂 `findings_fingerprint` 再断言
两个 dict 的指纹不同（同义反复，不驱动引擎），于是 5/5 全绿的同时，
引擎的授权层 fail-open、编造 finding、SMB URL 报错 scheme 全部无人过问。

本文件因此坚持：
  * 授权判定走**真的 `_authorize()`**（只 monkeypatch `parse_scope` 来控制"上界"这一层，
    这样上界与授权两层能被**分开**验证，而不是互相掩盖）；
  * finding 走**真的 `scan()`**，用记录型 fake 连接；
  * URL 身份用**引擎自己产出的字符串**，不是测试里手写的常量。
"""
from __future__ import annotations

import asyncio
import io
import logging
import types
from contextlib import contextmanager
from pathlib import Path

import pytest

import vulnclaw.engines.ad_enum_engine as ad_mod
from vulnclaw.core.dedupe import deterministic_dedupe, findings_fingerprint
from vulnclaw.engines import ENGINE_REGISTRY
from vulnclaw.engines.ad_enum_engine import _DEFAULT_QUERIES, ADEnumEngine
from vulnclaw.engines.base import BaseEngine

SOURCE = Path(__file__).resolve().parents[1] / "src" / "vulnclaw" / "engines" / "ad_enum_engine.py"
ENGINES_DIR = SOURCE.parent

NAMING = "DC=corp,DC=local"
# 兜底池在真实调度里只会传 URL/主机名，不会传 authorities。
LOOPBACK_TARGET = "127.0.0.1"
LOOPBACK_AUTH = ["ldap://127.0.0.1:389/"]


# --------------------------------------------------------------------------- #
# 替身
# --------------------------------------------------------------------------- #
class _FakeConn:
    """只实现引擎真正碰到的接口，并把每次 search 记下来（这是"有没有真查"的唯一证据）。"""

    def __init__(
        self,
        naming=NAMING,
        *,
        bind_ok=True,
        other=None,
        entries_by_needle=None,
    ):
        self.bind_ok = bind_ok
        self.searches: list[tuple] = []
        self.entries: list = []
        self.bound = False
        self.unbound = False
        other_value = {"defaultNamingContext": [naming]} if other is None else other
        self.server = types.SimpleNamespace(info=types.SimpleNamespace(other=other_value))
        self.entries_by_needle = entries_by_needle or {}

    def bind(self):
        self.bound = True
        return self.bind_ok

    def search(self, base, flt, attributes=None, paged_size=None):
        self.searches.append((base, flt, tuple(attributes or ())))
        self.entries = []
        # ⚠️ 匹配范围必须包含 **attributes**：quota 查询的过滤条件是
        # `(objectClass=domainDNS)`，`ms-DS-MachineAccountQuota` 出现在 attributes 里。
        # 只匹配 filter 会让那条用例永远拿不到条目，于是"编造 finding"的反向对照
        # 退化成"引擎没报"——看起来是绿的，其实什么都没测。
        haystack = f"{flt} {attributes}"
        for needle, entries in self.entries_by_needle.items():
            if needle in haystack:
                self.entries = list(entries)
                break
        return True

    def unbind(self):
        self.unbound = True
        return True


class _FakeSMB:
    def __init__(self, *args, **kwargs):
        self.creds = None
        self.closed = False

    def login(self, user, password):
        self.creds = (user, password)
        return True

    def listShares(self):
        return ["IPC$", "C$"]

    def close(self):
        self.closed = True
        return True


def _entry(**attrs):
    return types.SimpleNamespace(entry_attributes_as_dict=attrs)


class _ExplodingEntry:
    """`entry_attributes_as_dict` 是个会抛的属性 —— 模拟一个坏条目。"""

    @property
    def entry_attributes_as_dict(self):
        raise RuntimeError("simulated malformed directory entry")


@contextmanager
def _capture_warnings():
    """抓引擎**真正用的那个** logger 的 WARNING 及以上（"失败必须可见"的判据）。

    ⚠️ 必须用 `vulnclaw.core.logger.logger` 这个对象本身，不能用
    `logging.getLogger("vulnclaw")`：本项目的 logger 名字是 **`pentest_agent`**
    （实测 `logger.name == 'pentest_agent'`），按包名取会拿到一个没有 handler 的
    空 logger，于是所有"失败可见"断言都会**假绿成"没抓到 warning"**——
    我第一版就是这么写的，8 条里红了 5 条才暴露。
    """
    from vulnclaw.core.logger import logger as vlog

    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    handler.setLevel(logging.WARNING)
    vlog.addHandler(handler)
    old_level = vlog.level
    vlog.setLevel(logging.WARNING)
    try:
        yield buf
    finally:
        vlog.removeHandler(handler)
        vlog.setLevel(old_level)


def _authorize(monkeypatch, host, port, authorities, ceiling):
    """只替换"上界"这一层，让授权层被单独验证。"""
    monkeypatch.setattr(ad_mod, "parse_scope", lambda: list(ceiling))
    return ADEnumEngine()._authorize(host, port, authorities)


OPEN_CEILING: list[str] = []


# --------------------------------------------------------------------------- #
# 第一组：契约与接线
# --------------------------------------------------------------------------- #
def test_engine_contract():
    assert ADEnumEngine.name == "ad_enum"
    assert ADEnumEngine.danger == "guarded"
    assert ADEnumEngine.priority_params == []
    assert ADEnumEngine.max_payloads == 0
    assert inspect_is_coroutine(ADEnumEngine.scan)


def inspect_is_coroutine(func) -> bool:
    import inspect

    return inspect.iscoroutinefunction(func)


def test_ad_enum_is_target_driven_not_sample_driven():
    """反向对照锚点：**目标型**引擎必须保持 `requires_artifact=False`。

    `re_static` / `mobile_static` 置 True 是因为它们只吃本地样本路径；
    本引擎吃 host，若误置 True 就再也不会进覆盖率兜底池（= 能力静默消失）。
    """
    assert ADEnumEngine.requires_artifact is False
    assert BaseEngine.requires_artifact is False


def test_ad_enum_is_in_a_real_coverage_pool():
    """目标型引擎必须出现在**真**兜底池里（与 re_static 的断言方向相反）。"""
    from vulnclaw.ai.orchestration.phases.phases_taskgen import _coverage_fallback_pool

    pool = _coverage_fallback_pool([], ENGINE_REGISTRY)
    assert "ad_enum" in pool
    assert "re_static" not in pool
    assert "mobile_static" not in pool


def test_registry_entry_is_the_engine_class():
    assert ENGINE_REGISTRY["ad_enum"] is ADEnumEngine
    names = list(ENGINE_REGISTRY)
    assert len(names) == len(set(names)), "注册表出现重名键"


def test_coverage_fallback_calls_it_with_a_url_and_it_refuses():
    """兜底池只会传 URL、不会传 authorities ⇒ 必须 fail-closed（不是去连 LDAP）。"""
    constructed = []

    def factory(*args):
        constructed.append(args)
        raise AssertionError("must not construct a connection")

    out = asyncio.run(
        ADEnumEngine(ldap_factory=factory).scan("https://example.com/", authorities=None)
    )
    assert out == []
    assert constructed == []


# --------------------------------------------------------------------------- #
# 第二组：授权 = 上界 ∧ 显式目标（两层分开验证）
# --------------------------------------------------------------------------- #
def test_explicit_authority_allows(monkeypatch):
    allowed, reason = _authorize(monkeypatch, "dc.corp.local", 389, ["dc.corp.local"], OPEN_CEILING)
    assert allowed, reason


def test_unrelated_authority_refuses_even_for_loopback(monkeypatch):
    """⛔ 回归钉：修复前这条是 ALLOW。

    旧实现拿 `url_in_scope(target, authorities)` 当授权判定，而 `url_in_scope`
    对回环地址**一律放行**（core/http_client.py:121-122）⇒
    `authorities=["dc.corp.local"]` + `target=127.0.0.1` 直接通过。
    即"随便给一个无关授权，本机就被当成已授权"。
    """
    allowed, reason = _authorize(monkeypatch, LOOPBACK_TARGET, 389, ["dc.corp.local"], OPEN_CEILING)
    assert not allowed, "回环地址不得因'授权列表里有别的东西'而获得发包许可"
    assert "explicitly authorized" in reason


def test_empty_target_refuses(monkeypatch):
    """⛔ 回归钉：空 target 会拼出 `ldap://:389/`，其 hostname 为 None，
    而 `url_in_scope` 对空 host 返回 True（fail-open）。必须自己先拦。"""
    for bad in ("", "   ", None):
        allowed, reason = _authorize(monkeypatch, bad, 389, ["dc.corp.local"], OPEN_CEILING)
        assert not allowed, f"空 target {bad!r} 必须被拒"
        assert "empty target" in reason


def test_missing_authorities_refuses(monkeypatch):
    for none_like in (None, [], (), set()):
        allowed, reason = _authorize(monkeypatch, "dc.corp.local", 389, none_like, OPEN_CEILING)
        assert not allowed
        assert "authorities are required" in reason


def test_subdomain_of_authorized_apex_allows(monkeypatch):
    allowed, reason = _authorize(monkeypatch, "dc1.corp.local", 389, ["corp.local"], OPEN_CEILING)
    assert allowed, reason


def test_sibling_domain_is_not_covered_by_apex(monkeypatch):
    """反向对照：`evil-corp.local` 不得被 `corp.local` 命中（后缀必须是 `.` 分隔）。"""
    allowed, _ = _authorize(
        monkeypatch, "evil-corp.local", 389, ["corp.local"], OPEN_CEILING
    )
    assert not allowed


def test_port_mismatch_refuses_when_both_sides_pin_a_port(monkeypatch):
    allowed, reason = _authorize(
        monkeypatch, "dc.corp.local", 636, ["ldap://dc.corp.local:389/"], OPEN_CEILING
    )
    assert not allowed, "两侧都显式给了端口且不一致 ⇒ 必须拒绝"
    assert "explicitly authorized" in reason


def test_authority_without_port_does_not_false_refuse(monkeypatch):
    """反向对照：授权条目常只写主机名，此时不因端口拒绝（否则 636 会被误拒）。"""
    allowed, reason = _authorize(monkeypatch, "dc.corp.local", 636, ["dc.corp.local"], OPEN_CEILING)
    assert allowed, reason


def test_bare_host_port_authority_is_parsed(monkeypatch):
    """授权条目既可能是 `dc.corp.local:389` 也可能带 scheme，两种都要认。"""
    allowed, reason = _authorize(
        monkeypatch, "dc.corp.local", 389, ["dc.corp.local:389"], OPEN_CEILING
    )
    assert allowed, reason


def test_ceiling_is_necessary_even_when_explicitly_authorized(monkeypatch):
    """⛔ 本项目的铁律：ALLOWED_SCOPE 是**上界（必要非充分）**，不是授权。

    显式授权了 `dc.corp.local`，但上界只允许 `only-this.example.com`
    ⇒ 仍必须拒绝（否则就是 2026-10-07 事故的翻版）。
    """
    allowed, reason = _authorize(
        monkeypatch, "dc.corp.local", 389, ["dc.corp.local"], ["only-this.example.com"]
    )
    assert not allowed
    assert "ceiling" in reason


def test_both_layers_satisfied_allows(monkeypatch):
    """反向对照：两层都满足时必须放行（证明上面的拒绝是"上界"造成的，不是函数恒假）。"""
    allowed, reason = _authorize(
        monkeypatch, "dc.corp.local", 389, ["dc.corp.local"], ["corp.local"]
    )
    assert allowed, reason


def test_scope_exception_fails_closed(monkeypatch):
    """上界校验自身抛异常时不得放行。"""
    def boom():
        raise RuntimeError("scope backend down")

    monkeypatch.setattr(ad_mod, "parse_scope", boom)
    allowed, reason = ADEnumEngine()._authorize("dc.corp.local", 389, ["dc.corp.local"])
    assert not allowed
    assert "failed closed" in reason


# --------------------------------------------------------------------------- #
# 第三组：不得编造 finding
# --------------------------------------------------------------------------- #
def _quota_searches(conn):
    return [s for s in conn.searches if "MachineAccountQuota" in str(s[2])]


def test_no_quota_finding_when_nothing_was_returned():
    """⛔ 回归钉：旧实现只看 `conn` 有没有 `extend` 属性就报 "was queried"。

    两个子场景都必须不报：
    (a) 查询**一个条目都没返回**；
    (b) 返回了条目，但**条目里没有那个属性** ⇒ `_first_value(...)` 是 None。

    ⚠️ (b) 是变异 M6（`if value in (None, ""):` → `if False:`）逼出来的：
    当初只有 (a)，于是"条目在但值缺失时照样上报 `quota=None`"这个
    **编造 finding** 的形态完全没被钉住 —— M6 活下来了。
    """
    # (a) 零条目
    conn = _FakeConn()
    findings = asyncio.run(
        ADEnumEngine(ldap_factory=lambda *a: conn).scan(
            LOOPBACK_TARGET, None, authorities=LOOPBACK_AUTH
        )
    )
    methods = [f["method"] for f in findings]
    assert "LDAP-MACHINE-ACCOUNT-QUOTA" not in methods
    assert "LDAP-ROOTDSE" in methods, "常规枚举本身必须仍然工作"

    # (b) 有条目、但条目里没有配额属性
    conn2 = _FakeConn(entries_by_needle={"MachineAccountQuota": [_entry(distinguishedName="DC=corp,DC=local")]})
    findings2 = asyncio.run(
        ADEnumEngine(ldap_factory=lambda *a: conn2).scan(
            LOOPBACK_TARGET, None, authorities=LOOPBACK_AUTH
        )
    )
    quota2 = [f for f in findings2 if f["method"] == "LDAP-MACHINE-ACCOUNT-QUOTA"]
    assert quota2 == [], (
        f"条目里根本没有 ms-DS-MachineAccountQuota，却上报了 quota：{quota2}"
        "（值缺失时报 quota=None 就是编造 finding）"
    )


def test_quota_finding_requires_a_real_query():
    """任何 quota finding 的存在都必须伴随一次真的 quota 查询。"""
    conn = _FakeConn(
        entries_by_needle={"MachineAccountQuota": [_entry(**{"ms-DS-MachineAccountQuota": ["10"]})]}
    )
    findings = asyncio.run(
        ADEnumEngine(ldap_factory=lambda *a: conn).scan(
            LOOPBACK_TARGET, None, authorities=LOOPBACK_AUTH
        )
    )
    quota = [f for f in findings if f["method"] == "LDAP-MACHINE-ACCOUNT-QUOTA"]
    assert quota, "反向对照：真查到了值却不上报，等于把能力做没了"
    assert _quota_searches(conn), "报了 quota 却一个包都没发 ⇒ 编造 finding"
    assert "10" in quota[0]["description"]
    assert quota[0]["quota"] == "10"


def test_quota_search_failure_is_visible_not_silent():
    class _RaisingConn(_FakeConn):
        def search(self, base, flt, attributes=None, paged_size=None):
            if "MachineAccountQuota" in str(attributes):
                raise RuntimeError("quota query blew up")
            return super().search(base, flt, attributes, paged_size)

    conn = _RaisingConn()
    with _capture_warnings() as buf:
        findings = asyncio.run(
            ADEnumEngine(ldap_factory=lambda *a: conn).scan(
                LOOPBACK_TARGET, None, authorities=LOOPBACK_AUTH
            )
        )
    assert [f["method"] for f in findings] == ["LDAP-ROOTDSE"], "附加能力失败不得影响主枚举"
    assert "machine-account-quota" in buf.getvalue()


# --------------------------------------------------------------------------- #
# 第四组：SMB finding 的身份必须是真的
# --------------------------------------------------------------------------- #
def test_smb_finding_uses_smb_scheme_and_port_445():
    """⛔ 回归钉：旧实现传的是 LDAP 的 port，URL 变成 `ldap://host:389/host`。"""
    findings = asyncio.run(
        ADEnumEngine(
            ldap_factory=lambda *a: _FakeConn(),
            smb_factory=lambda *a, **k: _FakeSMB(),
        ).scan(LOOPBACK_TARGET, None, authorities=LOOPBACK_AUTH, smb=True)
    )
    smb = [f for f in findings if f["method"] == "SMB-NULL-SESSION"]
    assert len(smb) == 1
    url = smb[0]["url"]
    assert url.startswith("smb://"), f"SMB finding 的 URL 必须是 smb://，实际 {url!r}"
    assert ":445/" in url, f"SMB 端口必须是 445，实际 {url!r}"
    assert url == f"smb://{LOOPBACK_TARGET}:445/{LOOPBACK_TARGET}"


def test_smb_not_attempted_unless_requested():
    """反向对照：不传 smb=True 时不得构造 SMB 连接。"""
    constructed = []

    def factory(*args, **kwargs):
        constructed.append(args)
        return _FakeSMB()

    findings = asyncio.run(
        ADEnumEngine(ldap_factory=lambda *a: _FakeConn(), smb_factory=factory).scan(
            LOOPBACK_TARGET, None, authorities=LOOPBACK_AUTH
        )
    )
    assert constructed == []
    assert not [f for f in findings if f["method"].startswith("SMB")]


def test_ldap_only_finding_urls_use_ldap_scheme():
    findings = asyncio.run(
        ADEnumEngine(ldap_factory=lambda *a: _FakeConn()).scan(
            LOOPBACK_TARGET, None, authorities=LOOPBACK_AUTH
        )
    )
    assert findings
    for f in findings:
        assert f["url"].startswith("ldap://")
        assert f["type"] == "active_directory"


def test_dn_is_percent_encoded_in_the_url():
    """DN 里必须做百分号编码 —— 否则 `/` 会凭空造出 URL 路径层级。

    ⚠️ 这条是变异 M7（`quote(str(dn), safe="=, ")` → `str(dn)`）逼出来的。
    当初用的是 `CN=Alice,DC=corp,DC=local` 这种 DN，而 `=` `,` 空格**都在
    safe 集合里** ⇒ 编不编码结果完全一样，M7 于是活下来了。
    要真正钉住它，DN 里必须带一个 `quote` 会改写的字符：`/` 不在
    `safe="=, "` 里（默认 safe 才含 `/`），所以 `/` → `%2F`。
    """
    dn = "CN=ops/team,DC=corp,DC=local"
    # `_entry_finding` 返回 Optional：条目**没有任何值得报的属性**时它返回 None。
    # 所以这里必须给 `adminCount`，否则拿到的是空列表，测的就不是编码了。
    entry = _entry(distinguishedName=dn, adminCount=["1"])
    conn = _FakeConn(entries_by_needle={_DEFAULT_QUERIES[0][1]: [entry]})
    findings = asyncio.run(
        ADEnumEngine(ldap_factory=lambda *a: conn).scan(
            LOOPBACK_TARGET, None, authorities=LOOPBACK_AUTH
        )
    )
    urls = [f["url"] for f in findings if f["method"] == "LDAP-USERS"]
    assert len(urls) == 1, f"应恰好一条 users finding，实际 {urls}"
    url = urls[0]
    assert "%2F" in url, f"DN 里的 `/` 没有被百分号编码：{url}"
    path = url.split("://", 1)[1].split("/", 1)[1]
    assert "/" not in path, f"编码后仍有多余路径分隔符（DN 未整体编码）：{url}"
    assert path.startswith("CN=ops%2Fteam,DC=corp,DC=local"), f"safe 集合口径变了：{path}"


# --------------------------------------------------------------------------- #
# 第五组：失败必须可见（不得静默空转）
# --------------------------------------------------------------------------- #
def test_missing_naming_context_warns():
    conn = _FakeConn(other={})
    with _capture_warnings() as buf:
        findings = asyncio.run(
            ADEnumEngine(ldap_factory=lambda *a: conn).scan(
                LOOPBACK_TARGET, None, authorities=LOOPBACK_AUTH
            )
        )
    assert findings == []
    assert "defaultNamingContext" in buf.getvalue(), "静默空转 = 不可见失败"


def test_bind_failure_warns():
    conn = _FakeConn(bind_ok=False)
    with _capture_warnings() as buf:
        findings = asyncio.run(
            ADEnumEngine(ldap_factory=lambda *a: conn).scan(
                LOOPBACK_TARGET, None, authorities=LOOPBACK_AUTH
            )
        )
    assert findings == []
    assert "bind failed" in buf.getvalue()


def test_connection_failure_warns():
    def factory(*args):
        raise RuntimeError("no route to host")

    with _capture_warnings() as buf:
        findings = asyncio.run(
            ADEnumEngine(ldap_factory=factory).scan(
                LOOPBACK_TARGET, None, authorities=LOOPBACK_AUTH
            )
        )
    assert findings == []
    assert "connection failed" in buf.getvalue()


def test_missing_ldap3_dependency_warns(monkeypatch):
    """真缺依赖（不是替换方法绕开被测代码）必须留下可见 warning。"""
    import sys

    monkeypatch.setitem(sys.modules, "ldap3", None)
    with _capture_warnings() as buf:
        findings = asyncio.run(
            ADEnumEngine().scan(LOOPBACK_TARGET, None, authorities=LOOPBACK_AUTH)
        )
    assert findings == []
    assert "LDAP connection failed" in buf.getvalue()


def test_one_bad_entry_does_not_discard_the_rest():
    """⛔ 回归钉：旧实现的 `except` 包住整个 for ⇒ 一个坏条目废掉该查询余下全部。

    这里三个条目：好、坏、好。修复后**两个好的都必须留下**。
    """
    users_filter = _DEFAULT_QUERIES[0][1]
    conn = _FakeConn(
        entries_by_needle={
            users_filter: [
                _entry(distinguishedName="CN=Alice,DC=corp,DC=local", adminCount=["1"]),
                _ExplodingEntry(),
                _entry(distinguishedName="CN=Bob,DC=corp,DC=local", adminCount=["1"]),
            ]
        }
    )
    with _capture_warnings() as buf:
        findings = asyncio.run(
            ADEnumEngine(ldap_factory=lambda *a: conn).scan(
                LOOPBACK_TARGET, None, authorities=LOOPBACK_AUTH
            )
        )
    dns = [f["parameter"] for f in findings if f["method"] == "LDAP-USERS"]
    assert dns == ["CN=Alice,DC=corp,DC=local", "CN=Bob,DC=corp,DC=local"], (
        f"坏条目之后的条目被丢弃了：{dns}"
    )
    assert "entry skipped" in buf.getvalue(), "跳过条目必须留痕"


# --------------------------------------------------------------------------- #
# 第六组：身份与去重（用引擎自己产出的东西）
# --------------------------------------------------------------------------- #
def test_two_different_dns_produce_two_identities():
    findings = asyncio.run(
        ADEnumEngine(ldap_factory=lambda *a: _FakeConn()).scan(
            LOOPBACK_TARGET, None, authorities=LOOPBACK_AUTH
        )
    )
    a = {**findings[0], "parameter": "CN=Alice", "url": findings[0]["url"] + "CN=Alice"}
    b = {**findings[0], "parameter": "CN=Bob", "url": findings[0]["url"] + "CN=Bob"}
    assert findings_fingerprint(a) != findings_fingerprint(b)
    kept, _ = deterministic_dedupe([a, dict(a)])
    assert len(kept) == 1


# --------------------------------------------------------------------------- #
# 第七组：机制守卫
# --------------------------------------------------------------------------- #
def test_every_engine_module_compiles():
    """语法网：整个 engines/ 目录每个模块都必须能编译。

    ⛔ 这条网抓的就是本文件诞生时那个真事故 —— Codex 交付的
    `ad_enum_engine.py:52` 把 `quote(dn, safe="=, ")` 写在 f-string 的替换字段里
    并转义了引号，**Python 不允许替换字段内出现反斜杠**，文件根本不是合法 Python
    （实测 3.14.6 仍报 `unexpected character after line continuation character`；
    ruff 以 `target-version = "py311"` 判为
    "Cannot use an escape sequence (backslash) in f-strings on Python 3.11"）。
    """
    paths = sorted(ENGINES_DIR.glob("*.py"))
    assert len(paths) > 30, f"只扫到 {len(paths)} 个引擎模块，守卫可能失明"
    broken = []
    for path in paths:
        try:
            compile(path.read_bytes(), str(path), "exec")
        except SyntaxError as exc:
            broken.append((path.name, exc.lineno, exc.msg))
    assert broken == [], f"引擎目录存在无法编译的模块：{broken}"


def test_compile_net_has_teeth():
    """守卫自身的反向对照：喂已知坏样本必须命中。"""
    bad = 'def f(dn):\n    return f"{quote(dn, safe=\\"=, \\")}"\n'
    with pytest.raises(SyntaxError):
        compile(bad, "<known-bad>", "exec")


# ⚠️ 这里**故意没有**再加一个"AST 级检测 f-string 替换字段里的反斜杠"的守卫。
# 我试过，并且实测证明它做不到：
#   合法样本 `f"{a\nb}"`（a 后是真反斜杠）在 3.14.6 上同样报
#   `unexpected character after line continuation character`；
#   `tokenize.generate_tokens` 对同一形态直接抛 TokenError（检测器自己先死）。
# ⇒ 任何"替换字段里含反斜杠"的文件都**必然无法编译**，
#   所以 `test_every_engine_module_compiles` 就是这一族**完整且充分**的检测器。
#   硬加一个永远命中不了任何可编译文件的"检测器"，只会制造假的安全感。


# ======================================================================================
# 第八组：调度接线（2026-10-09 追加）
#
# 起因：`ad_enum` 是**严格 fail-closed** 的引擎 —— `_authorize` 要求
# 「上界（ALLOWED_SCOPE）∧ 显式 authorities」缺一不可，与 `phases_executor`
# D2 门 `_engine_task_target_allowed` 是同一条铁律（见
# docs/records/incidents/2026-10-07-allowed-scope-treated-as-authorization.md）。
#
# 这个性质带来一个**接线陷阱**：注册进静态池只是"会被调起"，若调度路径不传
# authorities，它每轮都被拒绝 ⇒ **零产出，却在 coverage 账本里记成"AD 能力已跑"**
# = 静默的能力膨胀。所以"注册"与"能拿到授权输入"是**两个独立的必须条件**，
# 下面两条分别钉住它们。
#
# 为什么这里用 AST 而不是行为调用：行为验证 `_execute_global_scan` 需要构造
# 一整个 orchestrator（session / _seen_ut / _dedup_key / _add_finding / checkpoint
# / coverage ledger / 计数器…），假 self 会比被测逻辑还长，且极易假绿。
# 而"调用点有没有传 authorities"本身就是一个**语法事实**，AST 是对该事实的
# 忠实读取（不是文本子串匹配）。
# ======================================================================================


def _dispatcher_scan_calls():
    """取出 `_execute_global_scan` 里所有 `engine.scan(...)` 调用的关键字名集合。"""
    import ast
    import pathlib

    p = (pathlib.Path(__file__).resolve().parents[1] / "src" / "vulnclaw"
         / "ai" / "orchestration" / "phases" / "phases_executor.py")
    tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"))
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.AsyncFunctionDef) or node.name != "_execute_global_scan":
            continue
        for sub in ast.walk(node):
            if not isinstance(sub, ast.Call) or not isinstance(sub.func, ast.Attribute):
                continue
            if sub.func.attr != "scan":
                continue
            found.append({kw.arg for kw in sub.keywords})
    return found


def test_global_dispatcher_passes_authorities_to_scan():
    """`_execute_global_scan` 必须把本轮**显式授权目标**传给引擎。

    否则严格 fail-closed 的引擎（ad_enum）会被每轮调起、每轮拒绝：
    零产出却记账为"已跑"。补齐这一条，"注册"才等于"真能工作"。
    """
    calls = _dispatcher_scan_calls()
    assert calls, (
        "前置条件失效：在 _execute_global_scan 里找不到任何 `engine.scan(...)` 调用"
        "（函数改名或调用形态变了？）"
    )
    missing = [c for c in calls if "authorities" not in c]
    assert not missing, (
        f"目标级调度未传 authorities：{missing}。"
        "严格 fail-closed 的引擎会每轮被拒（零产出而 coverage 记为已跑）"
    )


def test_dispatcher_authorities_comes_from_the_explicit_target_set():
    """传进去的必须是 `_scan_authorized_hosts(self)`（本轮显式目标），
    不能是 `parse_scope()`（那只是**上界**，用它当授权就是 2026-10-06 的 P0 越界根源）。"""
    import ast
    import pathlib

    p = (pathlib.Path(__file__).resolve().parents[1] / "src" / "vulnclaw"
         / "ai" / "orchestration" / "phases" / "phases_executor.py")
    src = p.read_text(encoding="utf-8", errors="replace")
    tree = ast.parse(src)

    callee_names = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.AsyncFunctionDef) or node.name != "_execute_global_scan":
            continue
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr == "scan":
                for kw in sub.keywords:
                    if kw.arg == "authorities":
                        callee_names.add(ast.unparse(kw.value))

    assert callee_names, "没找到 authorities= 的实参表达式"
    assert callee_names == {"_scan_authorized_hosts(self)"}, (
        f"authorities 的来源不对：{sorted(callee_names)}。"
        "必须是 _scan_authorized_hosts(self)；用 parse_scope()（ALLOWED_SCOPE 上界）"
        "当授权正是本仓库 2026-10-06 的 P0 越界根因"
    )
    assert "def _scan_authorized_hosts" in src, "前置条件失效：源函数不存在"


def test_ad_enum_is_statically_scheduled():
    """`ad_enum` 是**目标型**引擎，必须进静态调度池（否则只能靠运行时兜底 ⇒ 兜底失效即静默不调度）。"""
    import ast
    import pathlib

    p = (pathlib.Path(__file__).resolve().parents[1] / "src" / "vulnclaw"
         / "ai" / "orchestration" / "phases" / "phases_taskgen.py")
    tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"))
    glob = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", None) == "global_engines":
            if isinstance(node.value, (ast.List, ast.Tuple)):
                glob = {e.value for e in node.value.elts if isinstance(e, ast.Constant)}
    assert glob, "前置条件失效：读不出 global_engines"
    assert "ad_enum" in glob, (
        f"ad_enum 未静态入目标级池（现有 {len(glob)} 项）。"
        "它是 target 型引擎，不入池就只靠运行时兜底 —— 兜底被 except 吞掉即静默不调度"
    )
    assert "re_static" not in glob and "mobile_static" not in glob, (
        "样本型引擎混进了**发 URL 的**目标级池：调度器会拿扫描 target（URL）调它"
    )


# ======================================================================================
# 第九组：`userAccountControl` 危险位判定（只读，零额外流量）
#
# ⚠️ 这些位**全部**来自 `_DEFAULT_QUERIES` 本来就在查的 `userAccountControl` 属性，
# 判定发生在 `_entry_finding` 里 —— **没有新增任何 LDAP 查询、没有新增任何网络动作**，
# 更不会在目标上产生认证失败日志或票据请求。
# ======================================================================================

# 常量名 → (模块常量, 位值, 期望出现在 description 里的标志名, 期望的语义文本)
# ⚠️ ACCOUNTDISABLE 的文案是**既有**的 "account disabled"（既有断言依赖它，不许改），
#    所以它那两列都是原文；其余位是本次新增，标志名与中文语义同时写进 description。
UAC_DANGEROUS_BITS = [
    ("_UAC_ACCOUNTDISABLE", 0x00000002, "account disabled", "account disabled"),
    ("_UAC_PASSWD_NOTREQD", 0x00000020, "PASSWD_NOTREQD", "密码可为空"),
    ("_UAC_PASSWD_CANT_CHANGE", 0x00000040, "PASSWD_CANT_CHANGE", "用户不能改密码"),
    ("_UAC_ENCRYPTED_TEXT_PWD_ALLOWED", 0x00000080, "ENCRYPTED_TEXT_PWD_ALLOWED", "允许可逆加密存储密码"),
    ("_UAC_DONT_EXPIRE_PASSWORD", 0x00010000, "DONT_EXPIRE_PASSWORD", "密码永不过期"),
    ("_UAC_TRUSTED_FOR_DELEGATION", 0x00080000, "TRUSTED_FOR_DELEGATION", "可被委派"),
    ("_UAC_DONT_REQ_PREAUTH", 0x00400000, "DONT_REQ_PREAUTH", "AS-REP roastable"),
]


def _users_findings_for_uac(uac_value):
    """真的跑一次 `scan()`，把 users 查询的结果喂进去，取回 users finding。"""
    users_filter = _DEFAULT_QUERIES[0][1]
    entry = _entry(
        distinguishedName="CN=Alice,DC=corp,DC=local", userAccountControl=[str(uac_value)]
    )
    conn = _FakeConn(entries_by_needle={users_filter: [entry]})
    findings = asyncio.run(
        ADEnumEngine(ldap_factory=lambda *a: conn).scan(
            LOOPBACK_TARGET, None, authorities=LOOPBACK_AUTH
        )
    )
    return [f for f in findings if f["method"] == "LDAP-USERS"]


def test_uac_bit_constants_match_the_well_known_values():
    """去魔数守卫：常量表的值必须等于 AD 规范里的位值（改错一位 = 判定全错）。"""
    for name, expected, _flag, _zh in UAC_DANGEROUS_BITS:
        actual = getattr(ad_mod, name, None)
        assert actual == expected, f"{name} 应为 {hex(expected)}，实际 {actual!r}"


@pytest.mark.parametrize("name,bit,flag,_zh", UAC_DANGEROUS_BITS)
def test_each_dangerous_uac_bit_is_reported(name, bit, flag, _zh):
    """每个危险位单独置位都必须产出一条 users finding（缺一个 = 该位没判）。"""
    hits = _users_findings_for_uac(bit)
    assert len(hits) == 1, f"{flag} 置位后应恰好一条 users finding，实际 {hits}"
    assert flag in hits[0]["description"], (
        f"{flag} 置位但 description 里没有该标志：{hits[0]['description']!r}"
    )


@pytest.mark.parametrize("name,bit,flag,zh", UAC_DANGEROUS_BITS)
def test_each_dangerous_uac_bit_carries_its_chinese_meaning(name, bit, flag, zh):
    """标志名之外还要带上中文语义 —— 只给魔数/英文缩写等于没解释风险。"""
    hits = _users_findings_for_uac(bit)
    assert zh in hits[0]["description"], (
        f"{flag} 的 description 缺中文语义 {zh!r}：{hits[0]['description']!r}"
    )


def test_clean_account_produces_no_finding():
    """反向对照：普通账号（NORMAL_ACCOUNT=0x200，无危险位）不得产出 finding。

    没有这条，把判定写成 `if True: reasons.append(...)` 也会全绿 —— 那等于
    对**每一个账号**都报风险。
    """
    hits = _users_findings_for_uac(0x0200)
    assert hits == [], f"UAC 干净的账号不该产出 finding，实际 {hits}"


def test_uac_zero_produces_no_finding():
    """UAC 完全为空（属性缺失/为 0）时也不得产出 finding。"""
    hits = _users_findings_for_uac(0)
    assert hits == [], f"UAC=0 的账号不该产出 finding，实际 {hits}"


def test_multiple_dangerous_bits_are_all_reported():
    """多个位同时置位 ⇒ 全部进 description（不是短路只报第一个）。"""
    combined = 0x00000020 | 0x00010000 | 0x00080000
    hits = _users_findings_for_uac(combined)
    desc = hits[0]["description"]
    for flag in ("PASSWD_NOTREQD", "DONT_EXPIRE_PASSWORD", "TRUSTED_FOR_DELEGATION"):
        assert flag in desc, f"{flag} 未出现在合并命中的 description 里：{desc!r}"


def test_uac_non_numeric_value_is_treated_as_zero():
    """坏值不得崩、也不得编造 finding（`_uac_of` 返回 0）。"""
    users_filter = _DEFAULT_QUERIES[0][1]
    entry = _entry(distinguishedName="CN=Alice,DC=corp,DC=local", userAccountControl=["not-a-number"])
    conn = _FakeConn(entries_by_needle={users_filter: [entry]})
    findings = asyncio.run(
        ADEnumEngine(ldap_factory=lambda *a: conn).scan(
            LOOPBACK_TARGET, None, authorities=LOOPBACK_AUTH
        )
    )
    assert [f for f in findings if f["method"] == "LDAP-USERS"] == []


# --------------------------------------------------------------------------- #
# P1-4：AD 攻击路径（纯计算，零网络）
# --------------------------------------------------------------------------- #
import ast as _ast

from vulnclaw.engines import ad_attack_path as _path_mod
from vulnclaw.engines.ad_attack_path import (
    PATH_METHODS,
    PRIVILEGED_GROUPS,
    analyze_ad_attack_paths,
)

# 各查询的 filter（`_DEFAULT_QUERIES` 的 (kind, filter, attrs) 三元组）
# ⚠️ 顺序是 users / groups / computers / trusts —— 不要按字面猜下标
_USERS_FLT = _DEFAULT_QUERIES[0][1]
_GROUPS_FLT = _DEFAULT_QUERIES[1][1]
_COMPUTERS_FLT = _DEFAULT_QUERIES[2][1]


def test_path_uac_bits_match_engine():
    """两处 UAC 位值必须逐位相等 —— 漂移会让判定**静默失效**。

    `ad_attack_path` 故意**重列**位值（不能 import `ad_enum_engine`，否则成环），
    所以这个"重列"必须由机器校验。没有这条，改错一位 = 判定全错而测试全绿。
    """
    pairs = [
        ("UAC_ACCOUNTDISABLE", "_UAC_ACCOUNTDISABLE"),
        ("UAC_TRUSTED_FOR_DELEGATION", "_UAC_TRUSTED_FOR_DELEGATION"),
        ("UAC_NOT_DELEGATED", "_UAC_NOT_DELEGATED"),
        ("UAC_DONT_REQ_PREAUTH", "_UAC_DONT_REQ_PREAUTH"),
        ("UAC_TRUSTED_TO_AUTH_FOR_DELEGATION", "_UAC_TRUSTED_TO_AUTH_FOR_DELEGATION"),
    ]
    for path_name, engine_name in pairs:
        assert hasattr(_path_mod, path_name), f"ad_attack_path 缺 {path_name}"
        assert hasattr(ad_mod, engine_name), f"ad_enum_engine 缺 {engine_name}"
        assert getattr(_path_mod, path_name) == getattr(ad_mod, engine_name), (
            f"UAC 位值漂移：{path_name}={hex(getattr(_path_mod, path_name))} vs "
            f"{engine_name}={hex(getattr(ad_mod, engine_name))} ⇒ 判定静默失效"
        )


def test_path_module_imports_only_typing():
    """AST：`ad_attack_path.py` 只允许 import `typing` / `__future__`。

    有人加了 `requests`/`socket`/`ldap3` ⇒ "纯计算、零网络"的承诺当场变假。
    """
    tree = _ast.parse((ENGINES_DIR / "ad_attack_path.py").read_text(encoding="utf-8"))
    imports = []
    for node in _ast.walk(tree):
        if isinstance(node, _ast.Import):
            imports += [a.name for a in node.names]
        elif isinstance(node, _ast.ImportFrom):
            imports.append(node.module or "")
    allowed = {"typing", "__future__"}
    bad = [i for i in imports if i.split(".")[0] not in allowed]
    assert not bad, (
        f"ad_attack_path.py 引入了 {bad} ⇒ 不再是纯计算模块"
        f"（本单铁律：禁止 socket/requests/httpx/ldap3/impacket/subprocess）"
    )


def test_computers_query_requests_uac():
    """R1：`computers` 查询必须请求 `userAccountControl`。

    没有这个属性 ⇒ 计算机账户的委派位**永远取不回来**，
    而真实域里无约束委派主要配在计算机上 ⇒ "无约束委派识别"是声明有、实际零。
    """
    attrs = dict((q[0], q[2]) for q in _DEFAULT_QUERIES)["computers"]
    assert "userAccountControl" in attrs, (
        f"computers 查询仍不取 userAccountControl；实际 attributes={attrs}"
    )


def _run_paths(entries_by_needle):
    """跑一次真实 scan，返回全部 findings（走引擎，不是直接调模块）。"""
    conn = _FakeConn(entries_by_needle=entries_by_needle)
    return asyncio.run(
        ADEnumEngine(ldap_factory=lambda *a: conn).scan(
            LOOPBACK_TARGET, None, authorities=LOOPBACK_AUTH
        )
    )


def _methods(findings):
    return {f["method"] for f in findings}


def test_asrep_path_requires_enabled_account():
    """DONT_REQ_PREAUTH 且**未**禁用 ⇒ 产出 AD-PATH-ASREP。"""
    dn = "CN=svc_roast,DC=corp,DC=local"
    entry = _entry(
        distinguishedName=dn, sAMAccountName="svc_roast",
        userAccountControl=[0x00400000],          # DONT_REQ_PREAUTH，未禁用
    )
    found = _run_paths({_USERS_FLT: [entry]})
    assert "AD-PATH-ASREP" in _methods(found), (
        f"未启用预认证且未禁用的账户未产出 AS-REP 路径；methods={_methods(found)}"
    )


def test_asrep_path_suppressed_when_account_disabled():
    """反向：DONT_REQ_PREAUTH **且** ACCOUNTDISABLE ⇒ **不产出**该路径。

    没有这条 ⇒ 禁用的旧账户被报成可利用（误报）。
    """
    dn = "CN=old_disabled,DC=corp,DC=local"
    entry = _entry(
        distinguishedName=dn, sAMAccountName="old_disabled",
        userAccountControl=[0x00400000 | 0x00000002],   # 预认证关 **且** 账户禁用
    )
    found = _run_paths({_USERS_FLT: [entry]})
    assert "AD-PATH-ASREP" not in _methods(found), (
        "禁用的旧账户被报成 AS-REP Roastable ⇒ 误报"
    )


def test_kerberoast_path_requires_spn():
    """有 SPN ⇒ AD-PATH-KERBEROAST；无 SPN ⇒ 不产出。"""
    with_spn = _entry(
        distinguishedName="CN=svc_sql,DC=corp,DC=local", sAMAccountName="svc_sql",
        userAccountControl=[0x00000200], servicePrincipalName=["MSSQLSvc/db.corp.local"],
    )
    assert "AD-PATH-KERBEROAST" in _methods(_run_paths({_USERS_FLT: [with_spn]}))

    no_spn = _entry(
        distinguishedName="CN=plain,DC=corp,DC=local", sAMAccountName="plain",
        userAccountControl=[0x00000200],
    )
    assert "AD-PATH-KERBEROAST" not in _methods(_run_paths({_USERS_FLT: [no_spn]}))


def test_unconstrained_delegation_on_computer():
    """R1+R3.2 的目的：**计算机**账户置 TRUSTED_FOR_DELEGATION ⇒ 产出路径。"""
    entry = _entry(
        distinguishedName="CN=WEB01,DC=corp,DC=local", sAMAccountName="WEB01$",
        operatingSystem="Windows Server 2019",
        userAccountControl=[0x00080000],       # TRUSTED_FOR_DELEGATION
    )
    found = _run_paths({_COMPUTERS_FLT: [entry]})
    assert "AD-PATH-UNCONSTRAINED-DELEG" in _methods(found), (
        f"计算机账户的无约束委派未被识别；methods={_methods(found)}"
    )


def test_not_delegated_suppresses_delegation_path():
    """反向：TRUSTED_FOR_DELEGATION **与** NOT_DELEGATED 同置 ⇒ **不产出**。

    NOT_DELEGATED 是常见加固手段 —— 不判它就会把加固过的主机报成无约束委派（误报）。
    """
    entry = _entry(
        distinguishedName="CN=HARDENED,DC=corp,DC=local", sAMAccountName="HARDENED$",
        operatingSystem="Windows Server 2022",
        userAccountControl=[0x00080000 | 0x00100000],   # 委派位 + NOT_DELEGATED
    )
    found = _run_paths({_COMPUTERS_FLT: [entry]})
    assert "AD-PATH-UNCONSTRAINED-DELEG" not in _methods(found), (
        "置了 NOT_DELEGATED（已加固）仍被报成无约束委派 ⇒ 误报"
    )


def test_protocol_transition_requires_both_bits():
    """两个位同现 ⇒ AD-PATH-PROTOCOL-TRANSITION 且 Critical。"""
    entry = _entry(
        distinguishedName="CN=TRANS,DC=corp,DC=local", sAMAccountName="TRANS$",
        userAccountControl=[0x01000000 | 0x00080000],   # 协议转换 + 委派
    )
    found = _run_paths({_COMPUTERS_FLT: [entry]})
    paths = [f for f in found if f["method"] == "AD-PATH-PROTOCOL-TRANSITION"]
    assert paths, f"协议转换+委派未被识别；methods={_methods(found)}"
    assert paths[0]["severity"] == "Critical"


def test_protocol_transition_alone_is_not_reported():
    """反向：**只**置 TRUSTED_TO_AUTH_FOR_DELEGATION（正常约束委派）⇒ 不产出。

    没有这条 ⇒ 把正常配置报成高危（误报）。
    """
    entry = _entry(
        distinguishedName="CN=CONSTRAINED,DC=corp,DC=local", sAMAccountName="CONSTRAINED$",
        userAccountControl=[0x01000000],       # 仅协议转换（正常约束委派）
    )
    found = _run_paths({_COMPUTERS_FLT: [entry]})
    assert "AD-PATH-PROTOCOL-TRANSITION" not in _methods(found), (
        "仅协议转换（正常约束委派配置）被报成可冒充任意用户 ⇒ 误报"
    )


def test_privileged_member_upgrades_severity():
    """跨查询关联：同一属性组合，落在 `Domain Admins` 成员上应为 Critical。"""
    dn = "CN=svc_roast,DC=corp,DC=local"
    user = _entry(
        distinguishedName=dn, sAMAccountName="svc_roast",
        userAccountControl=[0x00400000],
    )
    group = _entry(
        cn="Domain Admins", member=[dn],
        distinguishedName="CN=Domain Admins,DC=corp,DC=local",
    )
    found = _run_paths({_USERS_FLT: [user], _GROUPS_FLT: [group]})
    paths = [f for f in found if f["method"] == "AD-PATH-ASREP"]
    assert paths, "特权组成员的 AS-REP 路径未产出"
    assert paths[0]["severity"] == "Critical", (
        f"域管成员的 AS-REP 应为 Critical，实际 {paths[0]['severity']} ⇒ 跨查询关联没生效"
    )


def test_admincount_orphan_requires_not_privileged():
    """adminCount=1 且**不在**特权组 ⇒ 产出；在特权组 ⇒ 不产出。"""
    orphan = _entry(
        distinguishedName="CN=orphan,DC=corp,DC=local", sAMAccountName="orphan",
        userAccountControl=[0x00000200], adminCount=["1"],
    )
    assert "AD-PATH-ADMINCOUNT-ORPHAN" in _methods(
        _run_paths({_USERS_FLT: [orphan]}))

    dn = "CN=still_admin,DC=corp,DC=local"
    still = _entry(
        distinguishedName=dn, sAMAccountName="still_admin",
        userAccountControl=[0x00000200], adminCount=["1"],
    )
    group = _entry(
        cn="Domain Admins", member=[dn],
        distinguishedName="CN=Domain Admins,DC=corp,DC=local",
    )
    assert "AD-PATH-ADMINCOUNT-ORPHAN" not in _methods(
        _run_paths({_USERS_FLT: [still], _GROUPS_FLT: [group]}))


def test_clean_principal_produces_no_path():
    """干净主体 ⇒ `analyze_ad_attack_paths` 返回 `[]`（照抄既有 :781 口径）。

    没有这条 ⇒ 把判定写成 `if True:` 也会全绿。
    """
    out = analyze_ad_attack_paths(
        [{"dn": "CN=clean,DC=corp,DC=local", "sam": "clean", "kind": "user",
          "uac": 0x00000200, "spn": False, "admin_count": 0}],
        {},
    )
    assert out == [], f"干净主体不该产出路径，实际 {out}"


def test_path_methods_are_all_implemented():
    """PATH_METHODS 的每一项都必须在产出代码里真的出现，且既有 5 项行为不回归。

    ⚠️ 2026-11-19：判据从 5 项扩到 9 项（域口令策略 / sIDHistory / LAPS / krbtgt 陈旧），
    后 4 项的输入是 domain 对象 / computer 对象 / krbtgt 主体，**单个用户主体无法全触发**
    ⇒ 原来「产出的 method 集合 == PATH_METHODS」的断言在结构上已不可能成立。
    改为三段（更强，不是放宽）：
      ① 源码级：每个 method 名字都必须出现在 ad_attack_path.py 的产出代码里
         （防「只加名字不加实现」——旧断言在扩表后连这种情况都测不出来）；
      ② 行为级：既有 5 项仍能被一个「五毒俱全」主体同时触发（防扩判据改坏老路径）；
      ③ 新增 4 项的正反例由 tests/test_ad_enum_new_paths.py 覆盖（构造 domain/LAPS/krbtgt 事实）。
    """
    _LEGACY_FIVE = frozenset({
        "AD-PATH-ASREP",
        "AD-PATH-KERBEROAST",
        "AD-PATH-UNCONSTRAINED-DELEG",
        "AD-PATH-PROTOCOL-TRANSITION",
        "AD-PATH-ADMINCOUNT-ORPHAN",
    })
    assert _LEGACY_FIVE <= set(PATH_METHODS), "既有 5 项不得从 PATH_METHODS 消失"
    src = (ENGINES_DIR / "ad_attack_path.py").read_text(encoding="utf-8")
    for method in PATH_METHODS:
        assert f'"{method}"' in src, f"{method} 只在 PATH_METHODS 里出现，没有实现"

    full = _entry(
        distinguishedName="CN=full,DC=corp,DC=local", sAMAccountName="full",
        userAccountControl=[0x00400000 | 0x00080000 | 0x01000000],
        servicePrincipalName=["HTTP/web.corp.local"],
    )
    orphan = _entry(
        distinguishedName="CN=orphan,DC=corp,DC=local", sAMAccountName="orphan",
        userAccountControl=[0x00000200], adminCount=["1"],
    )
    found = _run_paths({_USERS_FLT: [full, orphan]})
    got = {f["method"] for f in found if str(f["method"]).startswith("AD-PATH-")}
    assert _LEGACY_FIVE <= got, (
        f"既有 5 项路径必须仍能全部触发：\n"
        f"  缺少={sorted(_LEGACY_FIVE - got)}"
    )


def test_evidence_carries_honesty_disclaimer():
    """每条路径的 evidence 必须含"未做任何认证尝试" —— 不许暗示已验证可利用。"""
    entry = _entry(
        distinguishedName="CN=svc,DC=corp,DC=local", sAMAccountName="svc",
        userAccountControl=[0x00400000],
    )
    found = _run_paths({_USERS_FLT: [entry]})
    paths = [f for f in found if str(f["method"]).startswith("AD-PATH-")]
    assert paths, "没有产出任何路径，本条无法验证"
    for f in paths:
        assert "未做任何认证尝试" in f["evidence"], (
            f"{f['method']} 的 evidence 缺少诚实声明 ⇒ 读者会误以为已验证可利用"
        )


def test_search_call_count_unchanged():
    """零新增流量：一次 scan 的 `search()` 次数必须与改动前一致。

    ⚠️ 这是 R1 的**反向证明** —— 补属性**不许**新增查询。
    """
    conn = _FakeConn(entries_by_needle={})
    asyncio.run(
        ADEnumEngine(ldap_factory=lambda *a: conn).scan(
            LOOPBACK_TARGET, None, authorities=LOOPBACK_AUTH
        )
    )
    # 4 条 _DEFAULT_QUERIES + 1 次 machine-account-quota
    assert len(conn.searches) == 5, (
        f"search() 次数变了（实际 {len(conn.searches)}）⇒ 本单违反了零新增流量铁律"
    )


def test_unauthorized_scan_records_blocked(monkeypatch):
    """R3.5：未授权 ⇒ 账本里记 **blocked**（不是静默 `return []`）。"""
    from vulnclaw.core.coverage import (
        STATUS_BLOCKED,
        get_coverage_ledger,
        reset_coverage_ledger,
    )

    # 授权失败的前提：parse_scope 给不出上界（走真的 _authorize，不绕过）
    monkeypatch.setattr(ad_mod, "parse_scope", lambda *a, **k: None)
    reset_coverage_ledger()                   # 账本是进程级单例，必须重置
    conn = _FakeConn(entries_by_needle={})
    asyncio.run(
        ADEnumEngine(ldap_factory=lambda *a: conn).scan(LOOPBACK_TARGET, None)
    )
    rows = [r for r in get_coverage_ledger()._rows if r.get("engine") == "ad_enum"]
    assert rows, (
        "未授权的 scan 在账本里**零留痕** ⇒ '没扫'与'没授权'在账本中长得一模一样"
        "（本单 R3.5 要修的正是这件事）"
    )
    assert rows[-1]["status"] == STATUS_BLOCKED, (
        f"未授权应记 blocked，实际 status={rows[-1]['status']}"
    )


def test_profile_ad_assessment_exists():
    """R6：新增专用档位 `ad-assessment`，只跑 ad_enum。"""
    from vulnclaw.core.scan_profiles import PROFILES

    assert "ad-assessment" in PROFILES, f"缺少 ad-assessment；实际={sorted(PROFILES)}"
    assert PROFILES["ad-assessment"].engines == ("ad_enum",)


def test_privileged_groups_constant_is_stable():
    """特权组集合不得悄悄扩大 —— 扩了就等于放宽判据。"""
    assert PRIVILEGED_GROUPS == frozenset(
        {"domain admins", "enterprise admins", "administrators"})
