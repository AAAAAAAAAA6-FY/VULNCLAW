# -*- coding: utf-8 -*-
"""mobile_static 深度静态审计（Android + iOS）的判据守卫。

为什么另开一个文件
------------------
tests/test_mobile_static_guard.py 守的是「接线 + 不可静默失败 + 真 lxml 契约」；
本文件守的是**判据本身**：每条静态规则的正例与反例都必须由**现造的 ZIP 样本**
（最小 APK / 最小 IPA）驱动真引擎跑出来，而不是把引擎内部逻辑复刻一遍。

样本口径（与引擎的粗解析口径一致）
----------------------------------
* APK：zipfile 写**未编译文本**形态的 AndroidManifest.xml。本机装了 pyaxmlparser，
  它遇到未编译清单会返回 None（内部打印 "Are you trying to parse a plain XML
  file?"）⇒ 走哪条分支取决于环境。所以 Android 用例一律用 offline 夹具把
  pyaxmlparser 摘掉，钉死「纯离线 ZIP 解析」这条通路，结果才是确定的。
* 二进制 AXML（真 APK 的形态）另有用例：由测试自己按 ResChunk 布局编码，验证
  解析器与编码器口径一致；**它证明不了真机样本的保真度**，理由写在
  test_binary_axml_manifest_is_parsed 的 docstring 里。
* IPA：plistlib 写 Payload/Demo.app/Info.plist（plistlib.dumps 默认二进制 plist，
  与真 IPA 同形态）。

工作目录
--------
本机系统 TEMP 对 Python 子进程不可写，tempfile 会回退到仓库根 ⇒ pytest 的
basetemp 也会落到仓库根（pytest-of-*），撞 tests/test_layout_guard.py::test_root_is_clean。
所以这里**不用 tmp_path**，改用 _runtime_cache/tmp 下的隔离目录并在用例结束时删掉。
"""

from __future__ import annotations

import asyncio
import plistlib
import shutil
import sys
import uuid
import zipfile
from pathlib import Path

import pytest

from vulnclaw.engines.mobile_static_engine import MobileStaticEngine

ROOT = Path(__file__).resolve().parents[1]
ANDROID_URI = "http://schemas.android.com/apk/res/android"

IOS_TYPES = (
    "mobile_ios_app_transport",
    "mobile_ios_file_sharing",
    "mobile_ios_debug_entitlement",
)


@pytest.fixture()
def workdir():
    """_runtime_cache/tmp 下的隔离目录（理由见模块 docstring 末节）。"""
    base = ROOT / "_runtime_cache" / "tmp" / "mobile_static_depth" / uuid.uuid4().hex[:10]
    base.mkdir(parents=True, exist_ok=True)
    try:
        yield base
    finally:
        shutil.rmtree(base, ignore_errors=True)


@pytest.fixture()
def offline(monkeypatch):
    """摘掉 pyaxmlparser，钉死「纯离线 ZIP 解析」通路（见模块 docstring）。"""
    monkeypatch.setitem(sys.modules, "pyaxmlparser", None)


def _manifest(application_attrs: str = "", app_body: str = "", head_extra: str = "") -> str:
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="' + ANDROID_URI + '" package="com.example.vuln">\n'
        + head_extra
        + "  <application " + application_attrs + ">\n"
        + app_body
        + "  </application>\n"
        + "</manifest>\n"
    )


def _apk(workdir: Path, manifest, extra=None, name: str = "sample.apk") -> Path:
    path = workdir / name
    with zipfile.ZipFile(path, "w") as archive:
        if manifest is not None:
            payload = manifest if isinstance(manifest, bytes) else manifest.encode("utf-8")
            archive.writestr("AndroidManifest.xml", payload)
        archive.writestr("classes.dex", b"dex\n035\x00")
        for entry, data in (extra or {}).items():
            archive.writestr(entry, data)
    return path


def _ipa(workdir: Path, info: dict, extra=None, name: str = "sample.ipa") -> Path:
    path = workdir / name
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("Payload/Demo.app/Info.plist", plistlib.dumps(info))
        for entry, data in (extra or {}).items():
            archive.writestr(entry, data)
    return path


def _scan(path: Path):
    return asyncio.run(MobileStaticEngine().scan(str(path), None))


def _by_type(findings, kind: str):
    return [f for f in findings if f.get("type") == kind]


def _params(findings, kind: str) -> set:
    return {f.get("parameter") for f in _by_type(findings, kind)}


def _severity(findings, kind: str, parameter: str):
    for finding in _by_type(findings, kind):
        if finding.get("parameter") == parameter:
            return finding.get("severity")
    return None


def _evidence(findings, kind: str, parameter: str) -> str:
    for finding in _by_type(findings, kind):
        if finding.get("parameter") == parameter:
            return str(finding.get("evidence") or "")
    return ""


def _assert_shape(findings):
    """finding 形状沿用本文件既有约定（缺一条就说明有人换了发射口径）。"""
    assert findings, "没有产出"
    for finding in findings:
        assert finding.get("url", "").startswith("artifact://sha256/"), finding.get("url")
        assert finding.get("method") == "STATIC", finding.get("method")
        assert finding.get("severity") in {"High", "Medium", "Low", "Info"}, finding
        assert finding.get("confidence") == "High", finding
        assert isinstance(finding.get("evidence"), str) and finding["evidence"], finding


# ======================================================================================
# 第一组：application 上的三个开关（正例 + 反例成对出现）
# ======================================================================================


def test_debuggable_true_is_high(workdir, offline):
    apk = _apk(workdir, _manifest('android:debuggable="true"'))
    findings = _scan(apk)
    _assert_shape(findings)
    assert _severity(findings, "mobile_application_setting", "debuggable") == "High", (
        f"debuggable=true 未判 High：{[(f['parameter'], f['severity']) for f in findings]}"
    )
    assert "android:debuggable=true" in _evidence(findings, "mobile_application_setting", "debuggable")


def test_debuggable_false_is_not_reported(workdir, offline):
    """反向对照：debuggable=false 不得报（否则上一条是假绿）。"""
    apk = _apk(workdir, _manifest('android:debuggable="false"'))
    findings = _scan(apk)
    assert "debuggable" not in _params(findings, "mobile_application_setting")


def test_allow_backup_true_is_medium_but_false_is_silent(workdir, offline):
    on = _scan(_apk(workdir, _manifest('android:allowBackup="true"'), name="on.apk"))
    off = _scan(_apk(workdir, _manifest('android:allowBackup="false"'), name="off.apk"))
    assert _severity(on, "mobile_application_setting", "allowBackup") == "Medium"
    assert "allowBackup" not in _params(off, "mobile_application_setting"), (
        "allowBackup=false 被误报成开启"
    )


def test_allow_backup_is_implied_only_when_target_sdk_is_below_29(workdir, offline):
    """未声明 allowBackup 时的**隐式开启**：只有确知 targetSdk<29 才下结论。

    反例（targetSdk=33）必须不报 —— 判不出/不低于 29 时下结论就是造噪音。
    """
    old = _scan(_apk(
        workdir,
        _manifest(head_extra='  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="28"/>\n'),
        name="old.apk",
    ))
    new = _scan(_apk(
        workdir,
        _manifest(head_extra='  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>\n'),
        name="new.apk",
    ))
    assert _severity(old, "mobile_application_setting", "allowBackup") == "Medium"
    assert "implies android:allowBackup=true" in _evidence(old, "mobile_application_setting", "allowBackup")
    assert "allowBackup" not in _params(new, "mobile_application_setting"), (
        "targetSdk=33 未声明 allowBackup 也报了（拿默认值猜）"
    )


def test_allow_backup_implied_is_inconclusive_without_target_sdk(workdir, offline):
    """清单没写 uses-sdk、pyaxmlparser 也不可用 ⇒ targetSdk 判不出 ⇒ 必须不报。

    这条是**显式的 inconclusive 断言**：解析口径覆盖不了「默认值是否开启」这个
    问题（DEX/清单里都没有证据），不许假装命中。
    """
    apk = _apk(workdir, _manifest())
    findings = _scan(apk)
    assert "allowBackup" not in _params(findings, "mobile_application_setting")
    assert "mobile_manifest" in {f.get("type") for f in findings}, "样本本身必须解析成功"


def test_uses_cleartext_traffic_true_is_medium(workdir, offline):
    on = _scan(_apk(workdir, _manifest('android:usesCleartextTraffic="true"'), name="on.apk"))
    off = _scan(_apk(workdir, _manifest('android:usesCleartextTraffic="false"'), name="off.apk"))
    assert _severity(on, "mobile_application_setting", "usesCleartextTraffic") == "Medium"
    assert "usesCleartextTraffic" not in _params(off, "mobile_application_setting")


# ======================================================================================
# 第二组：导出组件（无 permission 才是 High；有 permission 不报）
# ======================================================================================


def test_exported_component_without_permission_is_high_per_type(workdir, offline):
    body = (
        '    <activity android:name=".LeakyActivity" android:exported="true"/>\n'
        '    <service android:name=".LeakyService" android:exported="true"/>\n'
        '    <receiver android:name=".LeakyReceiver" android:exported="true"/>\n'
        '    <provider android:name=".LeakyProvider" android:exported="true"/>\n'
    )
    findings = _scan(_apk(workdir, _manifest(app_body=body)))
    exported = _by_type(findings, "mobile_exported_component")
    assert len(exported) == 4, f"导出组件计数不对（应逐组件逐条）：{exported}"
    assert {f["severity"] for f in exported} == {"High"}
    for tag in ("activity", "service", "receiver", "provider"):
        assert any(f"type={tag};" in f["evidence"] for f in exported), f"{tag} 的 type 没写进证据"


def test_exported_component_with_permission_is_not_reported(workdir, offline):
    """有 android:permission 的导出组件不报：闸门是否存在是动态结论，静态阶段不下。"""
    body = (
        '    <receiver android:name=".GuardedReceiver" android:exported="true"\n'
        '              android:permission="com.example.vuln.SIGNATURE_ONLY"/>\n'
    )
    findings = _scan(_apk(workdir, _manifest(app_body=body)))
    exported = _params(findings, "mobile_exported_component")
    assert ".GuardedReceiver" not in exported, f"有 permission 的组件被报了：{exported}"


def test_implicitly_exported_component_stays_medium(workdir, offline):
    body = (
        '    <service android:name=".ImplicitService">\n'
        '      <intent-filter><action android:name="com.example.ACTION"/></intent-filter>\n'
        "    </service>\n"
        '    <activity android:name=".Quiet" android:exported="false"/>\n'
    )
    findings = _scan(_apk(workdir, _manifest(app_body=body)))
    assert _severity(findings, "mobile_exported_component", ".ImplicitService") == "Medium"
    assert ".Quiet" not in _params(findings, "mobile_exported_component")


def test_duplicate_component_entries_collapse_to_one_finding(workdir, offline):
    """同一 artifact 同类 finding 不重复（同名组件写两次不得报两条）。"""
    body = (
        '    <activity android:name=".Dup" android:exported="true"/>\n'
        '    <activity android:name=".Dup" android:exported="true"/>\n'
    )
    findings = _scan(_apk(workdir, _manifest(app_body=body)))
    assert len(_by_type(findings, "mobile_exported_component")) == 1


# ======================================================================================
# 第三组：network_security_config
# ======================================================================================


def test_network_security_config_cleartext_base_config_is_medium(workdir, offline):
    nsc = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<network-security-config>\n'
        '  <base-config cleartextTrafficPermitted="true"/>\n'
        "</network-security-config>\n"
    )
    on = _scan(_apk(workdir, _manifest(), extra={"res/xml/network_security_config.xml": nsc.encode("utf-8")}, name="on.apk"))
    findings = on
    assert _severity(findings, "mobile_network_security_config", "res/xml/network_security_config.xml") == "Medium", (
        f"base-config 全域放开明文未报：{[f['type'] for f in findings]}"
    )
    assert "cleartextTrafficPermitted" in _evidence(
        findings, "mobile_network_security_config", "res/xml/network_security_config.xml"
    )


def test_network_security_config_denying_cleartext_is_silent(workdir, offline):
    nsc = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<network-security-config>\n'
        '  <base-config cleartextTrafficPermitted="false"/>\n'
        "</network-security-config>\n"
    )
    findings = _scan(_apk(workdir, _manifest(), extra={"res/xml/network_security_config.xml": nsc.encode("utf-8")}))
    assert _by_type(findings, "mobile_network_security_config") == []


def test_network_security_config_domain_config_is_not_claimed(workdir, offline):
    """domain-config（逐域名放开明文）不在本引擎判据内 ⇒ 断言"不报"。

    口径边界（显式 inconclusive）：要判断 domain-config 是否真的生效，必须与清单
    里的 android:networkSecurityConfig 引用、域名清单、实际连接目标三方交叉，
    静态阶段证据不够 ⇒ 报 Medium 就是造噪音。这里断言"不命中"，而不是假装命中。
    """
    nsc = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<network-security-config>\n'
        '  <domain-config cleartextTrafficPermitted="true">\n'
        "    <domain includeSubdomains=\"true\">example.com</domain>\n"
        "  </domain-config>\n"
        "</network-security-config>\n"
    )
    findings = _scan(_apk(
        workdir, _manifest(), extra={"res/xml/network_security_config.xml": nsc.encode("utf-8")}
    ))
    assert _by_type(findings, "mobile_network_security_config") == []


def test_broken_network_security_config_leaves_a_warning(workdir, offline, caplog):
    """解析失败必须留 WARNING —— 否则「0 命中」会被读成「配置很安全」。"""
    with caplog.at_level("WARNING"):
        findings = _scan(_apk(
            workdir, _manifest(), extra={"res/xml/network_security_config.xml": b"not xml at all"}
        ))
    assert _by_type(findings, "mobile_network_security_config") == []
    assert any("network security config" in record.message for record in caplog.records), (
        f"坏配置没有可见告警：{[r.message for r in caplog.records]}"
    )


# ======================================================================================
# 第四组：硬编码密钥（High + 证据打码 + 同一密钥不重复 + 示例值不报）
# ======================================================================================

# AIza + 35 字符（长度由 test_secret_samples_really_match_the_patterns 钉住）
GOOGLE_KEY = "AIza" + "Sy" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"
AWS_KEY = "AKIAQWERTYUIOPASDFGH"
PEM_KEY = "-----BEGIN RSA PRIVATE KEY-----"


def _mask_of(secret: str) -> str:
    return secret[:4] + "*" * 8 + secret[-4:]


def test_secret_samples_really_match_the_patterns():
    """前置条件：样本必须真能匹配引擎的正则，否则后面的正例是空转。"""
    import re

    assert re.fullmatch(r"AIza[0-9A-Za-z_\-]{35}", GOOGLE_KEY), "Google Key 样本长度不对"
    assert re.fullmatch(r"AKIA[0-9A-Z]{16}", AWS_KEY), "AWS AKID 样本长度不对"


def test_strings_xml_secrets_are_high_and_masked(workdir, offline):
    strings = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        "<resources>\n"
        '  <string name="google_key">' + GOOGLE_KEY + "</string>\n"
        '  <string name="aws_key">' + AWS_KEY + "</string>\n"
        '  <string name="pem">' + PEM_KEY + "</string>\n"
        "</resources>\n"
    )
    findings = _scan(_apk(
        workdir, _manifest(), extra={"res/values/strings.xml": strings.encode("utf-8")}
    ))
    secrets = _by_type(findings, "mobile_hardcoded_secret")
    kinds = {f["parameter"].split(":", 1)[0] for f in secrets}
    assert kinds == {"google_api_key", "aws_access_key_id", "private_key_pem"}, (
        f"三类密钥没有全部命中：{kinds}"
    )
    assert {f["severity"] for f in secrets} == {"High"}

    blob = " ".join(
        str(f.get("evidence")) + " " + str(f.get("parameter")) for f in findings
    )
    for secret in (GOOGLE_KEY, AWS_KEY, PEM_KEY):
        assert secret not in blob, f"证据里出现了完整密钥（未打码）：{secret}"
        assert _mask_of(secret) in blob, f"打码形态不在证据里：{_mask_of(secret)}"


def test_same_secret_in_two_entries_collapses_to_one_finding(workdir, offline):
    """同一 artifact 同一个密钥出现在两个条目里只能算一条（不得刷成两条 High）。"""
    strings = "<resources><string name=\"k\">" + AWS_KEY + "</string></resources>"
    findings = _scan(_apk(
        workdir, _manifest(),
        extra={
            "res/values/strings.xml": strings.encode("utf-8"),
            "assets/config.json": ("{\"aws\":\"" + AWS_KEY + "\"}").encode("utf-8"),
        },
    ))
    assert len(_by_type(findings, "mobile_hardcoded_secret")) == 1


def test_public_doc_example_key_is_not_reported(workdir, offline):
    """AWS 官方文档的示例 AKID 是公开常量，报出来就是纯噪音（FP 防线）。"""
    strings = "<resources><string name=\"k\">AKIAIOSFODNN7EXAMPLE</string></resources>"
    findings = _scan(_apk(workdir, _manifest(), extra={"res/values/strings.xml": strings.encode("utf-8")}))
    assert _by_type(findings, "mobile_hardcoded_secret") == []


def test_secrets_inside_dex_are_not_claimed(workdir, offline):
    """口径边界（显式 inconclusive）：DEX 里的字符串不在本引擎的扫描范围。

    classes.dex 的字符串常量是「长度前缀 + 字节」编码，按字节正则扫会跨字符串
    边界拼出像密钥的片段 ⇒ 这里**故意不扫**，测试断言"不命中"，而不是假装能命中。
    说明：这条断言证明的是「不造伪命中」，不是「DEX 里真的没有密钥」。
    """
    path = workdir / "dex.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", _manifest().encode("utf-8"))
        archive.writestr("classes.dex", b"dex\n035\x00" + AWS_KEY.encode("ascii") + b"\x00")
    findings = _scan(path)
    assert _by_type(findings, "mobile_hardcoded_secret") == []


# ======================================================================================
# 第五组：iOS Info.plist 判据
# ======================================================================================


def test_ipa_arbitrary_loads_is_high(workdir):
    findings = _scan(_ipa(workdir, {
        "CFBundleIdentifier": "com.example.vuln",
        "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
    }))
    _assert_shape(findings)
    assert _severity(findings, "mobile_ios_app_transport", "NSAllowsArbitraryLoads") == "High", (
        f"ATS 全放开未判 High：{[(f['type'], f['severity']) for f in findings]}"
    )
    assert "NSAllowsArbitraryLoads=true" in _evidence(findings, "mobile_ios_app_transport", "NSAllowsArbitraryLoads")


def test_ipa_missing_ats_with_http_endpoint_is_medium(workdir):
    findings = _scan(_ipa(workdir, {
        "CFBundleIdentifier": "com.example.vuln",
        "APIBaseURL": "http://api.example.com/v1",
    }))
    assert _severity(findings, "mobile_ios_app_transport", "NSAppTransportSecurity") == "Medium", (
        f"缺 ATS 且出现 http:// 端点未判 Medium：{[f['type'] for f in findings]}"
    )
    assert "http://api.example.com" in _evidence(findings, "mobile_ios_app_transport", "NSAppTransportSecurity")


def test_ipa_ats_present_with_arbitrary_loads_false_is_silent(workdir):
    """反向对照：ATS 存在且只 allow false ⇒ 即使出现 http:// 端点也不报 Medium。

    口径就是「缺 NSAppTransportSecurity」才报——ATS 存在时是否真的放宽要看
    exception domains 的细则，静态阶段不下结论。
    """
    findings = _scan(_ipa(workdir, {
        "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": False},
        "APIBaseURL": "http://api.example.com/v1",
    }))
    assert _by_type(findings, "mobile_ios_app_transport") == []


def test_ipa_file_sharing_is_low_and_false_is_silent(workdir):
    on = _scan(_ipa(workdir, {"UIFileSharingEnabled": True}, name="on.ipa"))
    off = _scan(_ipa(workdir, {"UIFileSharingEnabled": False}, name="off.ipa"))
    assert _severity(on, "mobile_ios_file_sharing", "UIFileSharingEnabled") == "Low"
    assert _by_type(off, "mobile_ios_file_sharing") == []


def test_ipa_get_task_allow_is_high_even_when_nested(workdir):
    """get-task-allow 在真 IPA 里常位于 entitlements 子字典，嵌套也必须读到。"""
    on = _scan(_ipa(workdir, {
        "CFBundleIdentifier": "com.example.vuln",
        "Entitlements": {"get-task-allow": True, "application-identifier": "X"},
    }, name="on.ipa"))
    off = _scan(_ipa(workdir, {"Entitlements": {"get-task-allow": False}}, name="off.ipa"))
    assert _severity(on, "mobile_ios_debug_entitlement", "get-task-allow") == "High"
    assert _by_type(off, "mobile_ios_debug_entitlement") == []


def test_clean_ipa_reports_no_security_findings_but_stays_visible(workdir):
    """干净 plist：四条 iOS 判据全部不命中；但仍须留下可见产出（不静默 0 命中）。"""
    findings = _scan(_ipa(workdir, {
        "CFBundleIdentifier": "com.example.vuln",
        "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": False, "NSExceptionDomains": {}},
        "UIFileSharingEnabled": False,
        "APIBaseURL": "https://api.example.com/v1",
    }))
    assert {f.get("type") for f in findings} & set(IOS_TYPES) == set(), (
        f"干净 plist 被误报：{[f['type'] for f in findings]}"
    )
    assert _by_type(findings, "mobile_ipa"), "干净样本完全没有产出（静默 0 命中）"


def test_ipa_without_info_plist_is_visible(workdir, caplog):
    path = workdir / "empty.ipa"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("Payload/Demo.app/README.txt", b"no plist here")
    with caplog.at_level("WARNING"):
        findings = _scan(path)
    assert _by_type(findings, "mobile_manifest_unavailable"), f"缺 Info.plist 没有可见痕迹：{findings}"
    assert any("Info.plist" in record.message for record in caplog.records)


# ======================================================================================
# 第六组：二进制 AXML 通路 + 解析失败的可见性
# ======================================================================================


def _axml_pool(strings) -> bytes:
    """按 ResStringPool 布局编码（UTF-8 池）。"""
    offsets, data = [], b""
    for text in strings:
        offsets.append(len(data))
        raw = text.encode("utf-8")
        data += bytes([len(text), len(raw)]) + raw + b"\x00"
    header_size = 28
    strings_start = header_size + 4 * len(strings)
    size = strings_start + len(data)
    pad = (-size) % 4
    data += b"\x00" * pad
    size += pad

    def u16(value):
        return value.to_bytes(2, "little")

    def u32(value):
        return value.to_bytes(4, "little", signed=False)

    chunk = u16(0x0001) + u16(header_size) + u32(size)
    chunk += u32(len(strings)) + u32(0) + u32(0x100) + u32(strings_start) + u32(0)
    return chunk + b"".join(u32(x) for x in offsets) + data


def _axml_start(name_index: int, attrs) -> bytes:
    """按 ResXMLTree_node + ResXMLTree_attrExt 布局编码一个 START_ELEMENT。"""
    def u16(value):
        return value.to_bytes(2, "little")

    def u32(value):
        return value.to_bytes(4, "little", signed=False)

    attr_ext = u32(0xFFFFFFFF) + u32(name_index) + u16(20) + u16(20) + u16(len(attrs)) + u16(0) + u16(0) + u16(0)
    body = b""
    for ns_index, attr_index, raw_index, data_type, data in attrs:
        body += u32(ns_index) + u32(attr_index) + u32(raw_index)
        body += u16(8) + b"\x00" + bytes([data_type]) + u32(data)
    total = 16 + len(attr_ext) + len(body)
    node = u16(0x0102) + u16(16) + u32(total) + u32(1) + u32(0xFFFFFFFF)
    return node + attr_ext + body


def _axml_end(name_index: int) -> bytes:
    def u16(value):
        return value.to_bytes(2, "little")

    def u32(value):
        return value.to_bytes(4, "little", signed=False)

    return u16(0x0103) + u16(16) + u32(24) + u32(1) + u32(0xFFFFFFFF) + u32(name_index)


def _binary_manifest() -> bytes:
    # android: 属性必须带命名空间——真 AXML 里 android:debuggable 的 ns 索引指向
    # http://schemas.android.com/apk/res/android，而 package 是裸属性。
    strings = [
        ANDROID_URI, "manifest", "package", "com.example.binary",
        "application", "debuggable", "true",
    ]
    index = {text: position for position, text in enumerate(strings)}
    android = index[ANDROID_URI]
    body = (
        _axml_start(index["manifest"], [(0xFFFFFFFF, index["package"], index["com.example.binary"], 0x03, index["com.example.binary"])])
        + _axml_start(index["application"], [(android, index["debuggable"], index["true"], 0x03, index["true"])])
        + _axml_end(index["application"])
        + _axml_end(index["manifest"])
    )
    pool = _axml_pool(strings)

    def u16(value):
        return value.to_bytes(2, "little")

    def u32(value):
        return value.to_bytes(4, "little", signed=False)

    total = 8 + len(pool) + len(body)
    return u16(0x0003) + u16(8) + u32(total) + pool + body


def test_binary_axml_manifest_is_parsed(workdir, offline):
    """二进制 AXML（真 APK 的形态）必须走自研解析而不是被当成"清单不存在"。

    口径说明（不许假装）：本仓库没有任何真 APK 夹具，这条用例验证的是
    「测试按 ResChunk 布局编码的字节 ⇒ 引擎解出同样的属性值」，即编码器/解析器
    口径一致；它**不能**证明真机 APK 的保真度。真 APK 需要外部样本才能验，
    这里不宣称。
    """
    apk = _apk(workdir, _binary_manifest())
    findings = _scan(apk)
    assert _severity(findings, "mobile_application_setting", "debuggable") == "High", (
        f"二进制 AXML 未解析出 debuggable：{[f['type'] for f in findings]}"
    )
    metadata = _evidence(findings, "mobile_manifest", "manifest")
    assert "com.example.binary" in metadata, f"二进制清单里的 package 没读到：{metadata}"
    assert "source=raw-zip" in metadata


def test_corrupt_manifest_is_visible_not_silent(workdir, offline, caplog):
    """坏清单 ⇒ 可见的 *_unavailable finding + WARNING（inconclusive，不假装命中）。"""
    with caplog.at_level("WARNING"):
        findings = _scan(_apk(workdir, b"\x03\x00\x08\x00" + b"garbage-bytes"))
    assert _by_type(findings, "mobile_manifest_unavailable"), (
        f"坏清单没有任何可见痕迹：{[f['type'] for f in findings]}"
    )
    assert any(record.levelname == "WARNING" for record in caplog.records), (
        f"坏清单没有 WARNING：[r.message for r in caplog.records]"
    )
    assert _by_type(findings, "mobile_exported_component") == []
    assert _by_type(findings, "mobile_hardcoded_secret") == []

