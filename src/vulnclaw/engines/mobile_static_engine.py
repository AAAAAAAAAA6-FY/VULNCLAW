"""Offline static analysis for local Android APK artifacts."""

from __future__ import annotations

import hashlib
import os
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from vulnclaw.core.logger import logger
from vulnclaw.engines.base import BaseEngine

__all__ = ["MobileStaticEngine"]

# ⚠️ 2026-10-09：`pyaxmlparser.APK.get_android_manifest_xml()` 的返回类型是
# **`lxml.etree.Element`**（它自己的 docstring 就写着 `:rtype: lxml.etree.Element`），
# 既不是 bytes 也不是 str。初版把它当字符串用（`marker in xml` / `xml.find(needle, pos)`），
# 在真 APK 上必然抛 `'<' not supported between instances of 'NoneType' and 'int'`，
# 再被宽 except 吞掉 ⇒ **manifest / 权限 / 导出组件 / 应用设置全部丢失**，
# 而当时的守卫 4/4 全绿（它从不用真 APK 驱动引擎）。
# 正确姿势只有一个：用 Element API + android 命名空间读属性。
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
_TRUTHY = ("true", "1")

# 危险权限短名（`android.permission.X` 的最后一段）。仅用于标定 severity，
# 不参与"是否上报"——权限一律全量上报，漏报比多报贵得多。
_DANGEROUS_PERMISSIONS = frozenset({
    "READ_CONTACTS", "WRITE_CONTACTS", "READ_SMS", "SEND_SMS", "RECEIVE_SMS",
    "RECORD_AUDIO", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
    "ACCESS_BACKGROUND_LOCATION", "CAMERA", "READ_PHONE_STATE", "CALL_PHONE",
    "READ_CALL_LOG", "WRITE_CALL_LOG", "READ_EXTERNAL_STORAGE",
    "WRITE_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES",
    "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "QUERY_ALL_PACKAGES",
    "BIND_ACCESSIBILITY_SERVICE", "READ_LOGS", "PACKAGE_USAGE_STATS",
})


def _android_attr(element, name: str) -> str:
    """读 `android:<name>` 属性，缺失返回空串（绝不抛）。"""
    try:
        value = element.get(ANDROID_NS + name)
    except Exception:  # noqa: BLE001
        return ""
    return "" if value is None else str(value)


class MobileStaticEngine(BaseEngine):
    name = "mobile_static"
    description = "Offline static analysis of Android APK manifests, components, permissions, and native libraries"
    priority_params: List[str] = []
    max_payloads = 0
    # 吃的是**本地 APK 样本路径**，不是扫描 target（URL）。
    # 不声明的话 `_coverage_fallback_pool` 会把扫描 URL 当样本路径喂进来：
    # 逐条告警 + 零产出，还会在覆盖率统计里**伪装成"移动端能力已覆盖"**。
    requires_artifact = True

    async def check(self, url: str, param: str, normal_resp: Tuple[int, str, Dict], parsed_query: str, session, **kwargs) -> Optional[Dict]:
        return None

    @staticmethod
    def _finding(url: str, kind: str, parameter: str, evidence: str, severity: str = "Info") -> Dict[str, Any]:
        return {"url": url, "method": "STATIC", "type": kind, "parameter": parameter,
                "severity": severity, "confidence": "High", "evidence": evidence}

    @staticmethod
    def _warning(package: str, capability: str) -> None:
        logger.warning("mobile_static: missing dependency %s; %s unavailable", package, capability)

    def _manifest_findings(self, path: Path, artifact_url: str) -> List[Dict[str, Any]]:
        """解析 AndroidManifest.xml。

        分两段 try：**标量元数据**（包名/版本/SDK/权限）与**清单结构**（application
        设置、导出组件）互不牵连 —— 任何一段失败都不得把另一段已经收到的 findings 丢掉。
        初版是一个大 try 包到底，`except` 里直接 `return []`，于是清单结构一崩，
        前面收好的包名与全部权限一起消失（真 APK 实测：13/74 条权限 → 0 条）。
        """
        try:
            from pyaxmlparser import APK
        except ImportError:
            self._warning("pyaxmlparser", "Android APK manifest parsing")
            return []
        try:
            apk = APK(str(path))
        except Exception as exc:  # noqa: BLE001
            logger.warning("mobile_static: APK could not be opened by pyaxmlparser: %s", exc)
            return [
                self._finding(
                    artifact_url, "mobile_manifest_unavailable", "AndroidManifest.xml",
                    f"pyaxmlparser failed to open the artifact: {exc}", "Info",
                )
            ]

        findings: List[Dict[str, Any]] = []

        # ---- 第一段：标量元数据 + 权限（逐项容错，单项失败不影响其它项）----
        scalar_ok = False
        try:
            package = apk.get_package() or "unknown"
            scalar_ok = True
            findings.append(
                self._finding(
                    artifact_url, "mobile_manifest", "manifest",
                    "package={p}; versionName={vn}; versionCode={vc}; minSdk={mn}; targetSdk={tg}".format(
                        p=package,
                        vn=apk.get_androidversion_name() or "unknown",
                        vc=apk.get_androidversion_code() or "unknown",
                        mn=apk.get_min_sdk_version() or "unknown",
                        tg=apk.get_target_sdk_version() or "unknown",
                    ),
                )
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("mobile_static: manifest scalar metadata unavailable: %s", exc)

        try:
            for permission in apk.get_permissions() or []:
                short = str(permission).rsplit(".", 1)[-1]
                findings.append(
                    self._finding(
                        artifact_url, "mobile_permission", short,
                        f"permission={permission}; dangerous={'yes' if short in _DANGEROUS_PERMISSIONS else 'no'}",
                        "Medium" if short in _DANGEROUS_PERMISSIONS else "Info",
                    )
                )
        except Exception as exc:  # noqa: BLE001
            logger.warning("mobile_static: permission list unavailable: %s", exc)

        # ---- 第二段：清单结构（Element API；失败也不影响上面已收到的 findings）----
        try:
            manifest = apk.get_android_manifest_xml()
            if manifest is None:
                logger.warning("mobile_static: AndroidManifest.xml not present in the artifact")
                findings.append(
                    self._finding(
                        artifact_url, "mobile_manifest_unavailable", "AndroidManifest.xml",
                        "the artifact exposes no AndroidManifest.xml", "Info",
                    )
                )
            else:
                findings.extend(self._application_settings(manifest, artifact_url))
                findings.extend(self._exported_components(manifest, artifact_url))
        except Exception as exc:  # noqa: BLE001
            # 可见信号：清单结构没解析出来这件事必须留下痕迹，不能静默降级
            logger.warning("mobile_static: manifest structure parsing failed: %s", exc)
            findings.append(
                self._finding(
                    artifact_url, "mobile_manifest_unavailable", "AndroidManifest.xml",
                    f"manifest structure parsing failed: {exc}", "Info",
                )
            )

        if not scalar_ok and not findings:
            return []
        return findings

    @staticmethod
    def _application_settings(manifest, artifact_url: str) -> List[Dict[str, Any]]:
        """`<application>` 上的安全相关开关。

        走 Element API：`android:debuggable="true"` 这类属性在 lxml 里是**属性**，
        不是字符串片段；用子串匹配既读不到，也会被注释/引号变体骗过。

        这里**故意不吞异常**：解析失败由 `_manifest_findings` 统一转成
        `mobile_manifest_unavailable` 可见信号。内层各自 `except: pass` 会让
        清单结构整个崩掉却什么都不说 —— 那正是"静默降级"。
        """
        findings: List[Dict[str, Any]] = []
        applications = list(manifest.iter("application"))
        if not applications:
            return findings
        app = applications[0]
        for attr, severity in (
            ("usesCleartextTraffic", "Medium"),
            ("debuggable", "Medium"),
            ("allowBackup", "Low"),
        ):
            value = _android_attr(app, attr)
            if value.lower() in _TRUTHY:
                findings.append(
                    MobileStaticEngine._finding(
                        artifact_url, "mobile_application_setting", attr,
                        f"android:{attr}={value}", severity,
                    )
                )
        return findings

    @staticmethod
    def _exported_components(manifest, artifact_url: str) -> List[Dict[str, Any]]:
        """导出组件。

        除 `android:exported="true"` 外，**隐式导出**（Android 12 之前带 intent-filter
        且未显式声明 exported 的组件同样对外可达）也必须报出来，否则会漏掉真实攻击面。

        同样**故意不吞异常**（理由见 `_application_settings`）。
        """
        findings: List[Dict[str, Any]] = []
        for tag in ("activity", "service", "receiver", "provider"):
            for element in manifest.iter(tag):
                explicit = _android_attr(element, "exported")
                has_filter = any(True for _ in element.iter("intent-filter"))
                name = _android_attr(element, "name") or "unknown"
                if explicit.lower() in _TRUTHY:
                    findings.append(
                        MobileStaticEngine._finding(
                            artifact_url, "mobile_exported_component", name,
                            f"type={tag}; android:exported={explicit}", "Medium",
                        )
                    )
                elif not explicit and has_filter:
                    findings.append(
                        MobileStaticEngine._finding(
                            artifact_url, "mobile_exported_component", name,
                            f"type={tag}; implicitly exported (intent-filter present, "
                            f"android:exported not declared)", "Medium",
                        )
                    )
        return findings

    def _native_findings(self, names: List[str], artifact_url: str) -> List[Dict[str, Any]]:
        findings = []
        for name in names:
            if name.startswith("lib/") and name.endswith(".so"):
                parts = name.split("/")
                abi = parts[1] if len(parts) > 2 else "unknown"
                findings.append(self._finding(artifact_url, "mobile_native_library", name, f"abi={abi}; path={name}"))
        return findings

    async def scan(self, target: str, session, **kwargs) -> List[Dict[str, Any]]:
        if not target:
            logger.warning("mobile_static: no APK artifact supplied")
            return []
        path = Path(os.fspath(target)).expanduser()
        if not path.is_file():
            logger.warning("mobile_static: artifact does not exist or is not a file: %s", path)
            return []
        if path.suffix.lower() != ".apk" or not zipfile.is_zipfile(path):
            logger.warning("mobile_static: artifact is not a valid APK: %s", path)
            return []
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        artifact_url = f"artifact://sha256/{digest}/{path.name}"
        try:
            with zipfile.ZipFile(path) as archive:
                names = archive.namelist()
        except (OSError, zipfile.BadZipFile) as exc:
            logger.warning("mobile_static: APK archive parsing failed: %s", exc)
            return []
        findings = self._manifest_findings(path, artifact_url)
        findings.extend(self._native_findings(names, artifact_url))
        try:
            import androguard  # noqa: F401
        except ImportError:
            self._warning("androguard", "DEX/APK bytecode analysis")
        return findings or [self._finding(artifact_url, "mobile_apk", path.name, f"sha256={digest}; entries={len(names)}")]
