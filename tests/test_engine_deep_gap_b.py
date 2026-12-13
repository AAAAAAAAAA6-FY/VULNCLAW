# -*- coding: utf-8 -*-
"""DEEP_GAP 补测 B：re_static / mobile_static / iac_misconfig 的真实 deep 行为级测试。

覆盖口径（scripts/test_coverage_audit.py::_deep_test_engines）：
测试函数名含 _deep_ + 函数体内真实实例化引擎类并调用其 scan() + 调用
_deep_positive(...) 助手（同时在 assert 子树里显式断言 evidence 与 payload）。

三个引擎都是静态工件引擎，入口签名一致：
  * REStaticEngine.scan(target=<本地文件路径>, session, **kwargs)
  * MobileStaticEngine.scan(target=<本地 .apk/.ipa 路径>, session, **kwargs)
  * IacMisconfigEngine.scan(target=<本地目录>, session, **kwargs)

零外连纪律
----------
1. 三个引擎本身不发网络请求；仍显式关闭 AI 探针 / 浏览器验证开关
   (settings.ai_probe_enabled / settings.xss_browser_verify = False)。
2. iac_misconfig 的 trivy 通道会真的拉起 thirdparty/trivy.exe 子进程（本机已安装）
   => 测试把 vulnclaw.core.utils.get_tool_path 打桩为空串，让引擎走「trivy 未安装」
   分支，只保留 compose / Dockerfile 原生通道（用例另断言不存在 DS-* finding，
   作为「未起子进程」的可见证据）。
3. 显式写死 settings.enable_sast = True（IaC 审计总开关 ENABLE_SAST），避免受
   环境变量影响。
4. pyaxmlparser 用 monkeypatch 置 None => 强制引擎走自研离线清单解析
   （_parse_xml_payload / _manifest_from_raw）。原因：pyaxmlparser 面对「文本 XML
   清单」会读到空清单（实测只出 3 条 application_setting，行为随依赖版本漂移），
   置空后断言稳定。
5. re_static 的 YARA 通道指向临时空目录（不读 thirdparty），yara_x 扫不到规则即跳过。

断言口径
--------
三个引擎的 finding 契约里没有 payload 键（各引擎 _finding() 只产出 url / method /
type / parameter / severity / confidence / evidence + 引擎自有扩展）。静态分析里与
payload 等价的是「复现句柄」——工件 URL、规则 ID、文件:行号（parameter 字段）。
故本文件的 _deep_positive(...) 助手在 payload 缺失时回落到 parameter，并保持
「非空 + 子串命中」的同等强度断言；每个用例另显式断言 evidence 与 payload
（复现句柄）非空，绝不放水成恒真断言。
"""

from __future__ import annotations

import plistlib
import sys
import zipfile

import pytest

from vulnclaw.core.settings import settings
from vulnclaw.engines.iac_misconfig_engine import IacMisconfigEngine
from vulnclaw.engines.mobile_static_engine import MobileStaticEngine
from vulnclaw.engines.re_static_engine import REStaticEngine


# ---------------------------------------------------------------- 断言助手

def _deep_positive(finding, type_sub, evidence_markers, payload_sub=None):
    """深度正例断言助手（语义对齐 tests/test_engines_core.py:1476 的同名助手）。

    与通用 HTTP 引擎版的唯一差异：re_static / mobile_static / iac_misconfig 是
    静态工件引擎，其 finding 契约里没有 payload 键（各引擎 _finding() 只产出
    url / method / type / parameter / severity / confidence / evidence + 引擎扩展）。
    静态分析里与 payload 等价的是「复现句柄」——工件 URL、规则 ID、文件:行号
    （parameter 字段）。故 payload 缺失时回落到 parameter，并保持「非空 + 子串命中」
    的同等强度断言。
    """
    assert finding, "深度正例未检出"
    assert type_sub in str(finding.get("type", "")), finding.get("type")
    url = str(finding.get("url") or "")
    assert url.strip(), finding
    severity = str(finding.get("severity") or "")
    assert severity.strip(), finding
    evidence = str(finding.get("evidence") or "")
    assert evidence.strip(), finding
    for marker in evidence_markers:
        assert marker in evidence, (marker, evidence)
    payload = str(finding.get("payload") or finding.get("parameter") or "")
    assert payload.strip(), finding
    if payload_sub:
        assert payload_sub in payload, payload


def _pick(findings, type_name, parameter=None):
    """按 type（可选再按 parameter）挑出 finding 列表。"""
    hits = [f for f in findings if str(f.get("type") or "") == type_name]
    if parameter is not None:
        hits = [f for f in hits if str(f.get("parameter") or "") == parameter]
    return hits


# ---------------------------------------------------------------- 合成工件

_ANDROID_MANIFEST_XML = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.vuln">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="28" />
  <uses-permission android:name="android.permission.INTERNET" />
  <uses-permission android:name="android.permission.READ_SMS" />
  <application android:label="Demo" android:debuggable="true" android:usesCleartextTraffic="true" android:allowBackup="true">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN" />
        <category android:name="android.intent.category.LAUNCHER" />
      </intent-filter>
    </activity>
    <service android:name=".SyncService" android:exported="true" />
  </application>
</manifest>
"""

_NETWORK_SECURITY_XML = """<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
  <base-config cleartextTrafficPermitted="true">
    <trust-anchors>
      <certificates src="system" />
    </trust-anchors>
  </base-config>
</network-security-config>
"""

# 命中 mobile_static 的 google_api_key 正则：AIza + 35 位 [0-9A-Za-z_-]
_SECRET_PROPERTIES = "api_key=AIzaSy" + ("B" * 35) + "\n"

_COMPOSE_YML = """services:
  api:
    image: nginx:latest
    privileged: true
    network_mode: host
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /etc:/host-etc
    environment:
      DB_PASSWORD: admin123
    ports:
      - "2375:2375"
"""

_DOCKERFILE = """FROM alpine:3.19
ADD https://example.com/x.tar.gz /opt/x.tar.gz
"""


def _write_apk(path):
    """合成一个 APK 形态的 ZIP（清单用文本 XML，引擎走自研离线解析分支）。"""
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", _ANDROID_MANIFEST_XML)
        archive.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 32)
        archive.writestr("resources.arsc", b"\x00\x02")
        archive.writestr("res/xml/network_security_config.xml", _NETWORK_SECURITY_XML)
        archive.writestr("assets/config.properties", _SECRET_PROPERTIES)
        archive.writestr("lib/arm64-v8a/libdemo.so", b"\x7fELF" + b"\x00" * 16)
    return str(path)


def _write_ipa(path):
    """合成一个 IPA 形态的 ZIP（Payload/<App>.app/Info.plist）。"""
    plist = {
        "CFBundleIdentifier": "com.example.demo",
        "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
        "UIFileSharingEnabled": True,
        "get-task-allow": True,
    }
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("Payload/Demo.app/Info.plist", plistlib.dumps(plist))
    return str(path)


def _line_of(text, needle):
    """返回 needle 在 text 中的 1-based 行号（用于断言引擎给出的行号）。"""
    for index, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return index
    raise AssertionError("fixture 里找不到 %r" % (needle,))


# ---------------------------------------------------------------- 夹具

@pytest.fixture(autouse=True)
def _offline_static_env(monkeypatch):
    """零外连 + 确定性：关 AI 探针/浏览器验证、置空 pyaxmlparser、屏蔽 trivy 子进程。"""
    monkeypatch.setattr(settings, "ai_probe_enabled", False)
    monkeypatch.setattr(settings, "xss_browser_verify", False)
    monkeypatch.setattr(settings, "enable_sast", True)
    # pyaxmlparser 对文本 XML 清单读出空清单 => 强制走引擎自研离线解析（确定性）
    monkeypatch.setitem(sys.modules, "pyaxmlparser", None)
    # iac_misconfig 的 trivy 通道会真起子进程（本机 thirdparty/trivy.exe 存在）
    monkeypatch.setattr("vulnclaw.core.utils.get_tool_path", lambda *a, **k: "")


# ---------------------------------------------------------------- re_static

@pytest.mark.asyncio
async def test_re_static_deep_apk_archive_metadata_positive(tmp_path):
    """re_static：APK 形态 ZIP => re_apk_metadata + re_dex_metadata（真实调用 scan）。"""
    artifact = _write_apk(tmp_path / "demo.apk")
    engine = REStaticEngine()
    findings = await engine.scan(
        artifact, None, yara_rules_dir=str(tmp_path / "no_yara_rules")
    )
    assert findings, "re_static 未产出任何 finding"

    apk_meta = _pick(findings, "re_apk_metadata")
    assert apk_meta, findings
    finding = apk_meta[0]
    _deep_positive(
        finding,
        "re_apk_metadata",
        ["markers=", "AndroidManifest.xml", "classes.dex", "dex_files=1"],
        "APK",
    )
    assert finding.get("parameter") == "APK", finding
    assert finding.get("severity") == "Info", finding
    assert finding.get("method") == "STATIC", finding
    assert str(finding.get("url") or "").startswith("artifact://sha256/"), finding
    evidence = str(finding.get("evidence") or "")
    payload = str(finding.get("payload") or finding.get("parameter") or "")
    assert evidence.strip() and payload.strip(), finding

    dex_meta = _pick(findings, "re_dex_metadata", "classes.dex")
    assert dex_meta, findings
    _deep_positive(dex_meta[0], "re_dex_metadata", ["embedded DEX entry"], "classes.dex")


@pytest.mark.asyncio
async def test_re_static_deep_go_vulnerable_dependency_positive(tmp_path):
    """re_static：Go buildinfo 里的脆弱依赖 => re_go_vulnerable_dependency（KB 命中）。"""
    artifact = tmp_path / "app.bin"
    artifact.write_bytes(
        b"GO build info\n\ndep\tgolang.org/x/text\tv0.3.0\nmod\tgolang.org/x/net\tv0.5.0\n"
    )
    engine = REStaticEngine()
    findings = await engine.scan(
        str(artifact), None, yara_rules_dir=str(tmp_path / "no_yara_rules")
    )
    hits = [
        f
        for f in _pick(findings, "re_go_vulnerable_dependency")
        if "x/text" in str(f.get("parameter") or "")
    ]
    assert hits, findings
    finding = hits[0]
    _deep_positive(finding, "re_go_vulnerable_dependency", ["x/text"], "x/text")
    assert finding.get("severity") == "High", finding
    assert finding.get("method") == "STATIC", finding
    cve = str(finding.get("cve") or "")
    assert cve.strip(), finding
    assert cve in str(finding.get("evidence") or ""), (cve, finding.get("evidence"))
    evidence = str(finding.get("evidence") or "")
    payload = str(finding.get("payload") or finding.get("parameter") or "")
    assert evidence.strip() and payload.strip(), finding


@pytest.mark.asyncio
async def test_re_static_deep_unknown_artifact_metadata_positive(tmp_path):
    """re_static：无法识别的二进制 => 兜底结论 re_artifact_metadata（sha256/bytes 可见）。"""
    artifact = tmp_path / "blob.bin"
    artifact.write_bytes(b"\x00\x01\x02not-a-recognized-binary-format\xff")
    engine = REStaticEngine()
    findings = await engine.scan(
        str(artifact), None, yara_rules_dir=str(tmp_path / "no_yara_rules")
    )
    hits = _pick(findings, "re_artifact_metadata")
    assert hits, findings
    finding = hits[0]
    _deep_positive(finding, "re_artifact_metadata", ["sha256=", "bytes="], ".bin")
    assert finding.get("parameter") == ".bin", finding
    assert finding.get("severity") == "Info", finding
    assert str(finding.get("url") or "").startswith("artifact://sha256/"), finding
    evidence = str(finding.get("evidence") or "")
    payload = str(finding.get("payload") or finding.get("parameter") or "")
    assert evidence.strip() and payload.strip(), finding


# ---------------------------------------------------------------- mobile_static

@pytest.mark.asyncio
async def test_mobile_static_deep_android_apk_manifest_positive(tmp_path):
    """mobile_static：APK 清单/权限/开关/导出组件 => 一组真实 STATIC 正例。"""
    artifact = _write_apk(tmp_path / "demo.apk")
    engine = MobileStaticEngine()
    findings = await engine.scan(artifact, None)
    assert findings, "mobile_static 未产出任何 finding"

    manifest = _pick(findings, "mobile_manifest", "manifest")
    assert manifest, findings
    finding = manifest[0]
    _deep_positive(
        finding,
        "mobile_manifest",
        ["package=com.example.vuln", "targetSdk=28", "source=raw-zip"],
        "manifest",
    )
    assert str(finding.get("url") or "").startswith("artifact://sha256/"), finding
    assert finding.get("method") == "STATIC", finding
    evidence = str(finding.get("evidence") or "")
    payload = str(finding.get("payload") or finding.get("parameter") or "")
    assert evidence.strip() and payload.strip(), finding

    permission = _pick(findings, "mobile_permission", "READ_SMS")
    assert permission, findings
    _deep_positive(
        permission[0],
        "mobile_permission",
        ["permission=android.permission.READ_SMS", "dangerous=yes"],
        "READ_SMS",
    )
    assert permission[0].get("severity") == "Medium", permission[0]

    debuggable = _pick(findings, "mobile_application_setting", "debuggable")
    assert debuggable, findings
    _deep_positive(
        debuggable[0], "mobile_application_setting", ["android:debuggable=true"], "debuggable"
    )
    assert debuggable[0].get("severity") == "High", debuggable[0]

    exported = _pick(findings, "mobile_exported_component", ".MainActivity")
    assert exported, findings
    _deep_positive(
        exported[0],
        "mobile_exported_component",
        ["type=activity", "android:exported=true", "android:permission=absent"],
        "MainActivity",
    )
    assert exported[0].get("severity") == "High", exported[0]

    native = _pick(findings, "mobile_native_library", "lib/arm64-v8a/libdemo.so")
    assert native, findings
    _deep_positive(
        native[0],
        "mobile_native_library",
        ["abi=arm64-v8a", "path=lib/arm64-v8a/libdemo.so"],
        "lib/arm64-v8a/libdemo.so",
    )


@pytest.mark.asyncio
async def test_mobile_static_deep_android_network_config_and_secret_positive(tmp_path):
    """mobile_static：明文流量配置 + 硬编码密钥 => 两条独立正例。"""
    artifact = _write_apk(tmp_path / "demo.apk")
    engine = MobileStaticEngine()
    findings = await engine.scan(artifact, None)

    nsc = _pick(findings, "mobile_network_security_config", "res/xml/network_security_config.xml")
    assert nsc, findings
    _deep_positive(
        nsc[0],
        "mobile_network_security_config",
        ["entry=res/xml/network_security_config.xml", 'cleartextTrafficPermitted="true"'],
        "res/xml/network_security_config.xml",
    )
    assert nsc[0].get("severity") == "Medium", nsc[0]

    secret = _pick(findings, "mobile_hardcoded_secret")
    assert secret, findings
    _deep_positive(
        secret[0],
        "mobile_hardcoded_secret",
        ["entry=assets/config.properties", "kind=google_api_key", "masked=AIza"],
        "google_api_key",
    )
    assert secret[0].get("severity") == "High", secret[0]
    evidence = str(secret[0].get("evidence") or "")
    payload = str(secret[0].get("payload") or secret[0].get("parameter") or "")
    assert evidence.strip() and payload.strip(), secret[0]


@pytest.mark.asyncio
async def test_mobile_static_deep_ios_ipa_transport_and_debug_positive(tmp_path):
    """mobile_static：IPA 的 ATS 关闭 / 调试附加 => iOS 侧正例。"""
    artifact = _write_ipa(tmp_path / "demo.ipa")
    engine = MobileStaticEngine()
    findings = await engine.scan(artifact, None)
    assert findings, "mobile_static 未产出任何 finding"

    transport = _pick(findings, "mobile_ios_app_transport", "NSAllowsArbitraryLoads")
    assert transport, findings
    _deep_positive(
        transport[0],
        "mobile_ios_app_transport",
        ["entry=Payload/Demo.app/Info.plist", "NSAllowsArbitraryLoads=true"],
        "NSAllowsArbitraryLoads",
    )
    assert transport[0].get("severity") == "High", transport[0]

    debug = _pick(findings, "mobile_ios_debug_entitlement", "get-task-allow")
    assert debug, findings
    _deep_positive(
        debug[0],
        "mobile_ios_debug_entitlement",
        ["entry=Payload/Demo.app/Info.plist", "get-task-allow=true"],
        "get-task-allow",
    )
    assert debug[0].get("severity") == "High", debug[0]
    evidence = str(debug[0].get("evidence") or "")
    payload = str(debug[0].get("payload") or debug[0].get("parameter") or "")
    assert evidence.strip() and payload.strip(), debug[0]


# ---------------------------------------------------------------- iac_misconfig

@pytest.mark.asyncio
async def test_iac_misconfig_deep_compose_privileged_positive(tmp_path):
    """iac_misconfig：compose 危险配置 => CM-0001（privileged）+ 兄弟规则同批命中。"""
    root = tmp_path / "iac"
    root.mkdir()
    (root / "docker-compose.yml").write_text(_COMPOSE_YML, encoding="utf-8")

    engine = IacMisconfigEngine()
    findings = await engine.scan(str(root), None)
    assert findings, "iac_misconfig 未产出任何 finding"

    privileged = _pick(findings, "iac_misconfig_CM-0001")
    assert privileged, findings
    finding = privileged[0]
    _deep_positive(
        finding,
        "iac_misconfig_CM-0001",
        [
            "rule_id=CM-0001",
            "source=compose-native",
            "privileged: true",
            "file=docker-compose.yml",
            "service=api",
        ],
        "docker-compose.yml:%d" % _line_of(_COMPOSE_YML, "privileged: true"),
    )
    assert finding.get("severity") == "High", finding
    assert finding.get("method") == "STATIC", finding
    assert finding.get("rule_id") == "CM-0001", finding
    assert str(finding.get("url") or "").startswith("artifact://iac/"), finding
    assert int(finding.get("misconfig_line") or 0) == _line_of(_COMPOSE_YML, "privileged: true")
    evidence = str(finding.get("evidence") or "")
    payload = str(finding.get("payload") or finding.get("parameter") or "")
    assert evidence.strip() and payload.strip(), finding

    # 同一份 compose 里另外两条独立规则（宿主命名空间 / 弱口令）也必须命中
    assert _pick(findings, "iac_misconfig_CM-0002"), findings
    assert _pick(findings, "iac_misconfig_CM-0005"), findings
    # trivy 通道被本用例显式屏蔽（get_tool_path 打桩为空）=> 不得出现 DS-* 结论
    assert not [f for f in findings if "DS-" in str(f.get("type") or "")], findings


@pytest.mark.asyncio
async def test_iac_misconfig_deep_dockerfile_remote_add_positive(tmp_path):
    """iac_misconfig：Dockerfile ADD 远程 URL => CM-0008（dockerfile-native 通道）。"""
    root = tmp_path / "iac_docker"
    root.mkdir()
    (root / "Dockerfile").write_text(_DOCKERFILE, encoding="utf-8")

    engine = IacMisconfigEngine()
    findings = await engine.scan(str(root), None)
    assert findings, "iac_misconfig 未产出任何 finding"

    remote = _pick(findings, "iac_misconfig_CM-0008")
    assert remote, findings
    finding = remote[0]
    _deep_positive(
        finding,
        "iac_misconfig_CM-0008",
        [
            "rule_id=CM-0008",
            "source=dockerfile-native",
            "remote_urls=https://example.com/x.tar.gz",
            "file=Dockerfile",
        ],
        "Dockerfile:%d" % _line_of(_DOCKERFILE, "ADD https://"),
    )
    assert finding.get("severity") == "Medium", finding
    assert finding.get("method") == "STATIC", finding
    assert finding.get("rule_id") == "CM-0008", finding
    assert int(finding.get("misconfig_line") or 0) == _line_of(_DOCKERFILE, "ADD https://")
    evidence = str(finding.get("evidence") or "")
    payload = str(finding.get("payload") or finding.get("parameter") or "")
    assert evidence.strip() and payload.strip(), finding
    assert not [f for f in findings if "DS-" in str(f.get("type") or "")], findings
