"""`mobile_static` 引擎守卫。

2026-11-19 范围补充：引擎现在**同时吃 IPA**（iOS Info.plist：ATS/UIFileSharing/debug），
不再只是「Android APK」。本文件的历史用例仍以 APK 为主（它们守的是解析与去重口径），
iOS 侧的新判据由 `tests/test_mobile_static_depth.py` 覆盖。

## 为什么这个文件被重写

Codex 交回的初版守卫 **4/4 全绿**，而引擎的核心能力在**真 APK 上 100% 死掉**：

- `pyaxmlparser.APK.get_android_manifest_xml()` 的真实返回类型是 `lxml.etree.Element`
  （它自己的 docstring 写着 `:rtype: lxml.etree.Element`），初版却当 bytes/str 用。
  真 APK 实测抛 `'<' not supported between instances of 'NoneType' and 'int'`，
  被宽 `except` 吞掉后 `return []`，**把已经收好的包名与全部权限一起丢掉**：
  `BitgetWallet9400_bgwapp.apk` 13 条权限 → 0 条；`Telegram.apk` 74 条权限 → 0 条。
- 初版守卫为什么不红：它**从不驱动引擎**去解析任何 APK。
  `test_digest_identity_and_real_dedupe` 用手写 dict，`test_negative_control_digest_must_differ`
  干脆是 `assert a != b`（两个不同字符串字面量比较）—— **不可能因任何正确原因失败**。

## 本文件的守卫原则

1. 每个正向断言都配**反向对照**（干净清单不得报出设置/导出组件），
   使"无条件返回"这种假实现无法蒙混。
2. 用 `pyaxmlparser` 的**真实契约返回类型**（lxml Element）驱动真引擎，
   而不是用手写 dict 复刻逻辑。
3. 失败必须**可见**：缺依赖 / 清单缺失 / 清单结构崩，都要留下痕迹，不得静默 `[]`。
"""

from __future__ import annotations

import asyncio
import hashlib
import sys
import types
import zipfile
from pathlib import Path


from vulnclaw.core.dedupe import deterministic_dedupe
from vulnclaw.engines.base import BaseEngine
from vulnclaw.engines.mobile_static_engine import MobileStaticEngine

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src" / "vulnclaw" / "engines" / "mobile_static_engine.py"

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
# XML 里写的是裸 URI（`xmlns:android="http://..."`），不带花括号 —— 替换必须用这个。
ANDROID_URI = "http://schemas.android.com/apk/res/android"

# 有内容的清单：1 个显式导出 activity、1 个隐式导出 service、debuggable=true
MANIFEST_RICH = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.demo">
  <application android:debuggable="true" android:allowBackup="false">
    <activity android:name=".ExplicitActivity" android:exported="true"/>
    <service android:name=".ImplicitService">
      <intent-filter><action android:name="com.example.ACTION"/></intent-filter>
    </service>
    <provider android:name=".QuietProvider" android:exported="false"/>
  </application>
  <uses-permission android:name="android.permission.READ_SMS"/>
  <uses-permission android:name="android.permission.CAMERA"/>
  <uses-permission android:name="android.permission.INTERNET"/>
</manifest>
"""

# 干净清单：不得报出任何设置或导出组件（反向对照）
MANIFEST_CLEAN = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.clean">
  <application android:debuggable="false" android:allowBackup="false" android:usesCleartextTraffic="false">
    <activity android:name=".MainActivity" android:exported="false"/>
    <provider android:name=".QuietProvider" android:exported="false"/>
  </application>
</manifest>
"""

PERMISSIONS = [
    "android.permission.READ_SMS",
    "android.permission.CAMERA",
    "android.permission.INTERNET",
]


def _manifest_element(xml: str):
    """构建 pyaxmlparser 真实返回的那种对象：lxml.etree.Element。"""
    from lxml import etree

    return etree.fromstring(xml.encode("utf-8"))


class _FakeAPK:
    """契约替身：只复刻引擎实际调用的那 7 个方法，返回类型与真库一致。"""

    def __init__(self, _path, manifest_obj, permissions, package="com.example.demo"):
        self._manifest_obj = manifest_obj
        self._permissions = list(permissions)
        self._package = package

    def get_package(self):
        return self._package

    def get_androidversion_name(self):
        return "1.0"

    def get_androidversion_code(self):
        return "1"

    def get_min_sdk_version(self):
        return "21"

    def get_target_sdk_version(self):
        return "33"

    def get_permissions(self):
        return list(self._permissions)

    def get_android_manifest_xml(self):
        return self._manifest_obj


def _apk_file(tmp_path: Path, name: str = "sample.apk", payload: bytes = b"") -> Path:
    """造一个引擎自己的门禁认可的 APK（.apk 后缀 + 合法 zip）。"""
    path = tmp_path / name
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + payload)
        zf.writestr("classes.dex", b"dex\n035\x00")
        zf.writestr("lib/arm64-v8a/libdemo.so", b"\x7fELF")
    return path


def _install(monkeypatch, manifest_obj, permissions=PERMISSIONS, package="com.example.demo"):
    mod = types.ModuleType("pyaxmlparser")
    mod.APK = lambda p: _FakeAPK(p, manifest_obj, permissions, package)
    monkeypatch.setitem(sys.modules, "pyaxmlparser", mod)


def _scan(path: Path):
    return asyncio.run(MobileStaticEngine().scan(str(path), None))


def _types(findings) -> set:
    return {f.get("type") for f in findings}


def _params(findings, kind: str) -> set:
    return {f.get("parameter") for f in findings if f.get("type") == kind}


# ======================================================================================
# 第一组：接线（样本型引擎不得被 URL 调度）
# ======================================================================================


def test_engine_declares_requires_artifact():
    assert MobileStaticEngine.requires_artifact is True, (
        "mobile_static 吃的是本地 APK 路径，必须声明 requires_artifact = True，"
        "否则覆盖率兜底会每轮拿扫描 URL 调它（告警刷屏 + 覆盖率统计失真）"
    )


def test_base_engine_default_is_target_driven():
    """反向对照：默认必须是 False，不能让新机制把 HTTP 引擎全踢出兜底池。"""
    assert BaseEngine.requires_artifact is False


def test_mobile_static_is_not_in_a_real_coverage_pool():
    from vulnclaw.ai.orchestration.phases.phases_taskgen import _coverage_fallback_pool
    from vulnclaw.engines import ENGINE_REGISTRY

    assert "mobile_static" in ENGINE_REGISTRY, "前置条件失效：mobile_static 未注册"
    pool = _coverage_fallback_pool({}, ENGINE_REGISTRY)
    assert pool, "池为空说明推导逻辑坏了"
    assert "mobile_static" not in pool, f"mobile_static 出现在真实兜底池里（池大小={len(pool)}）"


# ======================================================================================
# 第二组：清单解析必须真的产出（初版在真 APK 上全丢，而守卫全绿）
# ======================================================================================


def test_real_contract_type_produces_manifest_and_permissions(tmp_path, monkeypatch):
    """核心回归：把 lxml Element（真库的真返回类型）交给引擎，必须真解析出来。"""
    apk = _apk_file(tmp_path)
    _install(monkeypatch, _manifest_element(MANIFEST_RICH))
    findings = _scan(apk)
    types = _types(findings)

    assert "mobile_manifest" in types, f"包名/版本元数据丢失：只得到 {types}"
    assert _params(findings, "mobile_manifest") == {"manifest"}
    perms = _params(findings, "mobile_permission")
    assert perms == {"READ_SMS", "CAMERA", "INTERNET"}, f"权限丢失或串味：{perms}"
    # 内容必须来自清单本身，不是占位
    evidence = next(f["evidence"] for f in findings if f.get("type") == "mobile_manifest")
    assert "com.example.demo" in evidence, f"包名没解析出来：{evidence}"
    assert "mobile_manifest_unavailable" not in types, "清单明明能解析，却报了不可用"


def test_permission_count_matches_the_manifest(tmp_path, monkeypatch):
    """权限条数必须等于清单里的 uses-permission 条数（不漏不造）。"""
    apk = _apk_file(tmp_path)
    _install(monkeypatch, _manifest_element(MANIFEST_RICH))
    findings = _scan(apk)
    assert len([f for f in findings if f.get("type") == "mobile_permission"]) == len(PERMISSIONS)


def test_dangerous_permission_is_marked_and_benign_is_not(tmp_path, monkeypatch):
    apk = _apk_file(tmp_path)
    _install(monkeypatch, _manifest_element(MANIFEST_RICH))
    findings = _scan(apk)
    sev = {f["parameter"]: f.get("severity") for f in findings if f.get("type") == "mobile_permission"}
    assert sev.get("READ_SMS") == "Medium", f"危险权限未标 Medium：{sev}"
    assert sev.get("INTERNET") == "Info", f"普通权限被误标：{sev}"


def test_clean_manifest_reports_no_settings_or_exported_components(tmp_path, monkeypatch):
    """反向对照：干净清单不得报出设置/导出组件 —— 否则上面两条正向断言是假绿。"""
    apk = _apk_file(tmp_path)
    _install(monkeypatch, _manifest_element(MANIFEST_CLEAN), permissions=[])
    findings = _scan(apk)
    types = _types(findings)
    assert "mobile_application_setting" not in types, f"干净清单报出了应用设置：{types}"
    assert "mobile_exported_component" not in types, f"干净清单报出了导出组件：{types}"
    assert "mobile_manifest" in types, "干净清单的包名元数据仍应产出"


# ======================================================================================
# 第三组：导出组件（显式 / 隐式 / 都不算）
# ======================================================================================


def test_explicitly_exported_component_detected(tmp_path, monkeypatch):
    apk = _apk_file(tmp_path)
    _install(monkeypatch, _manifest_element(MANIFEST_RICH))
    exported = _params(_scan(apk), "mobile_exported_component")
    assert ".ExplicitActivity" in exported, f"android:exported=true 的 activity 漏报：{exported}"


def test_implicitly_exported_component_detected(tmp_path, monkeypatch):
    """带 intent-filter 但未声明 exported 的组件同样对外可达（Android 12 之前）。"""
    apk = _apk_file(tmp_path)
    _install(monkeypatch, _manifest_element(MANIFEST_RICH))
    exported = _params(_scan(apk), "mobile_exported_component")
    assert ".ImplicitService" in exported, f"隐式导出组件漏报：{exported}"


def test_non_exported_component_is_not_reported(tmp_path, monkeypatch):
    """反向对照：exported=false 且无 intent-filter 的组件不得上报。"""
    apk = _apk_file(tmp_path)
    _install(monkeypatch, _manifest_element(MANIFEST_RICH))
    exported = _params(_scan(apk), "mobile_exported_component")
    assert ".QuietProvider" not in exported, f"exported=false 的组件被误报：{exported}"


def test_application_settings_detected_only_when_true(tmp_path, monkeypatch):
    apk = _apk_file(tmp_path)
    _install(monkeypatch, _manifest_element(MANIFEST_RICH))
    settings = _params(_scan(apk), "mobile_application_setting")
    assert "debuggable" in settings, f"debuggable=true 漏报：{settings}"
    assert "allowBackup" not in settings, "allowBackup=false 被误报为开启"


# ======================================================================================
# 第四组：失败必须可见（不得静默 []）
# ======================================================================================


def test_missing_pyelftools_style_dependency_is_visible(tmp_path, monkeypatch, caplog):
    """真走 ImportError 分支（把模块置 None），不替换被测方法绕开它。"""
    apk = _apk_file(tmp_path)
    monkeypatch.setitem(sys.modules, "pyaxmlparser", None)
    with caplog.at_level("WARNING"):
        findings = _scan(apk)
    assert any("pyaxmlparser" in r.message for r in caplog.records), (
        f"缺 pyaxmlparser 时没有可见告警：{[r.message for r in caplog.records]}"
    )
    # 清单能力不可用时，native 部分仍应有产出（不得整体静默）
    assert "mobile_native_library" in _types(findings), f"降级过度：{_types(findings)}"


def test_manifest_absent_leaves_a_visible_finding(tmp_path, monkeypatch, caplog):
    """清单缺失必须**两条痕迹都有**：finding + warning。

    ⚠️ 这里一开始只断言了 finding —— 变异 M8（把 warning 换成 `pass`）**活下来了**。
    "失败必须可见"这条纪律里，warning 是运维侧唯一的信号（finding 只在报告里），
    只钉 finding 等于放过一半。
    """
    apk = _apk_file(tmp_path)
    _install(monkeypatch, None)
    with caplog.at_level("WARNING"):
        findings = _scan(apk)
    assert "mobile_manifest_unavailable" in _types(findings), (
        f"清单缺失没有任何可见痕迹：{_types(findings)}"
    )
    assert any("AndroidManifest.xml not present" in r.message for r in caplog.records), (
        f"清单缺失没有可见告警：{[r.message for r in caplog.records]}"
    )


def test_manifest_structure_failure_leaves_a_visible_finding(tmp_path, monkeypatch, caplog):
    """清单结构解析崩了，必须留下可见痕迹，且不得丢掉已收到的权限 findings。

    ⚠️ warning 断言是变异 M9 补上的（当初只钉 finding ⇒ M9 活下来了）。
    """
    apk = _apk_file(tmp_path)

    class _Exploding:
        def iter(self, _tag):
            raise RuntimeError("simulated AXML corruption")

    _install(monkeypatch, _Exploding())
    with caplog.at_level("WARNING"):
        findings = _scan(apk)
    types = _types(findings)
    assert "mobile_manifest_unavailable" in types, f"清单结构崩了却无声：{types}"
    assert any("manifest structure parsing failed" in r.message for r in caplog.records), (
        f"清单结构解析失败没有可见告警：{[r.message for r in caplog.records]}"
    )
    assert _params(findings, "mobile_permission") == {"READ_SMS", "CAMERA", "INTERNET"}, (
        "清单结构崩溃把已经收好的权限 findings 一起丢了（初版正是这个缺陷）"
    )


def test_non_apk_is_rejected_with_a_warning(tmp_path, caplog):
    path = tmp_path / "x.txt"
    path.write_text("x", encoding="utf-8")
    with caplog.at_level("WARNING"):
        result = _scan(path)
    assert result == []
    assert any("not a valid APK" in r.message for r in caplog.records)


def test_missing_artifact_path_is_rejected_with_a_warning(tmp_path, caplog):
    with caplog.at_level("WARNING"):
        result = _scan(tmp_path / "nope.apk")
    assert result == []
    assert any("does not exist" in r.message for r in caplog.records)


# ======================================================================================
# 第五组：身份与去重（用**引擎自己产出的 URL**，不用手写 dict）
# ======================================================================================


def test_engine_produced_urls_carry_the_sample_digest(tmp_path, monkeypatch):
    apk = _apk_file(tmp_path)
    _install(monkeypatch, _manifest_element(MANIFEST_RICH))
    findings = _scan(apk)
    expected = hashlib.sha256(apk.read_bytes()).hexdigest()
    urls = {f["url"] for f in findings}
    assert urls, "没有任何产出"
    assert all(u.startswith(f"artifact://sha256/{expected}/") for u in urls), (
        f"产出 URL 未携带样本摘要 ⇒ 跨样本会被 dedupe 合并：{sorted(urls)[:2]}"
    )


def test_two_different_samples_do_not_merge(tmp_path, monkeypatch):
    """真引擎产出 → 真 dedupe：两个不同 APK 的同类发现不得合并。"""
    a = _apk_file(tmp_path, "a.apk", payload=b"AAA")
    b = _apk_file(tmp_path, "b.apk", payload=b"BBB")
    _install(monkeypatch, _manifest_element(MANIFEST_RICH))
    fa, fb = _scan(a), _scan(b)
    assert fa and fb
    merged, _ = deterministic_dedupe(fa + fb)
    assert len(merged) == len(fa) + len(fb), "不同样本的发现被合并了（URL 里没带摘要？）"


def test_same_sample_scanned_twice_merges(tmp_path, monkeypatch):
    """反向对照：同一样本两次必须合并，证明去重键本身是活的。"""
    apk = _apk_file(tmp_path)
    _install(monkeypatch, _manifest_element(MANIFEST_RICH))
    first = _scan(apk)
    second = _scan(apk)
    merged, _ = deterministic_dedupe(first + second)
    assert len(merged) == len(first), "同样本两次没合并（去重键失效）"


# ======================================================================================
# 第六组：源码级机制守卫
# ======================================================================================


def test_android_namespace_constant_is_the_real_one():
    """API 层的命名空间写错就永远读不到属性 —— 钉死真值。"""
    from vulnclaw.engines.mobile_static_engine import ANDROID_NS as ns

    assert ns == "{http://schemas.android.com/apk/res/android}"


def test_engine_does_not_parse_the_manifest_as_text(tmp_path, monkeypatch):
    """机制级：真返回类型必须是 Element，且引擎对它的属性读取走命名空间。

    初版把 Element 当字符串用（`marker in xml` / `xml.find(needle, pos)`），
    这个测试用真 Element 驱动，任何"退回字符串解析"的改动都会在这里变红。
    """
    apk = _apk_file(tmp_path)
    element = _manifest_element(MANIFEST_RICH)
    _install(monkeypatch, element)
    findings = _scan(apk)
    # 属性读取是命名空间限定的，不是子串匹配：把命名空间去掉后同一份 XML 应读不到值
    plain = _manifest_element(MANIFEST_RICH.replace(ANDROID_URI, "urn:not-android:"))
    assert _params(findings, "mobile_application_setting") == {"debuggable"}, (
        "应用设置的读取不像命名空间限定属性（可能是子串匹配）"
    )
    _install(monkeypatch, plain)
    degraded = _scan(apk)
    assert _params(degraded, "mobile_application_setting") == set(), (
        "换个命名空间仍能读到 android: 属性 ⇒ 实现不是按命名空间取值"
    )


def _string_marker_parsing_sites(tree):
    """返回 `(行号, 形态)`：疑似"按字符串标记解析清单"的位置。

    两种形态都是原缺陷的写法：
      A. 常量本身就是标记 —— `needle = "<activity"`
      B. 常量是 `<` 且参与加法拼接 —— `needle = "<" + tag`
    注意用 `value[1:]` 而不是 `value.rstrip("<")`：后者对 `"<activity"` 返回
    `"<activity"`（没有**尾部** `<`），`isalpha()` 因前导 `<` 为假 ⇒ 检测器自己瞎掉。
    """
    import ast

    hits = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.value.startswith("<") and node.value[1:].isalpha():
                hits.append((node.lineno, "constant"))
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            for side in (node.left, node.right):
                if isinstance(side, ast.Constant) and side.value == "<":
                    hits.append((getattr(side, "lineno", node.lineno), "concat"))
    return hits


def test_source_has_no_string_marker_parsing_of_the_manifest():
    """AST 守卫：本模块不得出现 `<activity` 这类标记与 xml.find(...) 组合。"""
    import ast

    tree = ast.parse(SOURCE.read_bytes(), filename=str(SOURCE))
    offenders = _string_marker_parsing_sites(tree)
    assert offenders == [], f"又出现了按字符串标记解析清单的写法：{offenders}"


def test_guard_detector_has_teeth():
    """守卫自身的反向对照：上面的检测器必须能抓到两种已知坏样本。"""
    import ast

    bad_a = 'needle = "<activity"\npos = xml.find(needle, pos)\n'
    bad_b = 'for tag in ("activity",):\n    needle = "<" + tag\n    pos = xml.find(needle, pos)\n'
    hits_a = _string_marker_parsing_sites(ast.parse(bad_a))
    hits_b = _string_marker_parsing_sites(ast.parse(bad_b))
    assert hits_a, "检测器对形态 A（常量即标记）无反应（守卫本身是假绿）"
    assert hits_b, "检测器对形态 B（`'<' + tag` 拼接）无反应（守卫本身是假绿）"
    # 反向的反向：正常写法不得命中
    clean = 'for tag in ("activity", "service"):\n    elements = list(manifest.iter(tag))\n'
    assert _string_marker_parsing_sites(ast.parse(clean)) == [], (
        "检测器会把正常的 manifest.iter(tag) 判成坏样本（误报）"
    )


def test_engine_scan_is_a_coroutine():
    import inspect

    assert inspect.iscoroutinefunction(MobileStaticEngine.scan)


def test_no_duplicate_engine_name_in_registry():
    from vulnclaw.engines import ENGINE_REGISTRY

    names = [getattr(e, "name", "") or k for k, e in ENGINE_REGISTRY.items()]
    assert len(names) == len(set(names)), "引擎名重复（注册表键与 name 不一致）"
