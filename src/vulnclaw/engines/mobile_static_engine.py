"""Offline static analysis for local Android APK and iOS IPA artifacts.

纯静态、零外部进程：不启动 apktool / jadx / aapt / idevicesyslog，不新增工具依赖，
只读 ZIP 内的字节。据此本文件自带两件基础设施：

* 最小 AXML 解析器 —— 真 APK 的 AndroidManifest.xml 与 res/xml/*.xml 都是编译后
  的二进制 AXML，xml.etree 读不了；
* 文本清单直读 —— 未编译的清单（测试样本、脱壳后的明文）走 ElementTree。

Android 判据（每条都落成 finding）：

* android:debuggable="true"                       => High
* android:allowBackup="true"（或未声明且 targetSdk<29：默认开启）=> Medium
* android:usesCleartextTraffic="true"             => Medium
* android:exported="true" 且无 android:permission 的
  activity/service/receiver/provider（逐组件、逐条 type）=> High
* network_security_config 里 <base-config cleartextTrafficPermitted="true"> => Medium
* strings.xml / 源码里的 Google API Key / AWS AKID / 私钥 => High（证据打码，只留前后 4 字符）

iOS 判据（见 _ios_findings）：

* NSAllowsArbitraryLoads=true                     => High
* 缺 NSAppTransportSecurity 且 Info.plist 有 http:// 端点 => Medium
* UIFileSharingEnabled=true                       => Low
* get-task-allow=true（debug 签名）               => High

解析失败一律留 WARNING + *_unavailable finding，不做静默 0 命中。"""

from __future__ import annotations

import hashlib
import os
import plistlib
import re
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from vulnclaw.core.logger import logger
from vulnclaw.engines.base import BaseEngine

__all__ = ["MobileStaticEngine"]

# At that time, the guard 4/4 was all green (it never used a real APK to drive the engine).
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
_TRUTHY = ("true", "1")

_DANGEROUS_PERMISSIONS = frozenset({
    "READ_CONTACTS", "WRITE_CONTACTS", "READ_SMS", "SEND_SMS", "RECEIVE_SMS",
    "RECORD_AUDIO", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
    "ACCESS_BACKGROUND_LOCATION", "CAMERA", "READ_PHONE_STATE", "CALL_PHONE",
    "READ_CALL_LOG", "WRITE_CALL_LOG", "READ_EXTERNAL_STORAGE",
    "WRITE_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES",
    "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "QUERY_ALL_PACKAGES",
    "BIND_ACCESSIBILITY_SERVICE", "READ_LOGS", "PACKAGE_USAGE_STATS",
})


# ============================================================================
# 深度静态审计：常量 + 最小 AXML 解析器
# ============================================================================
# 自带 AXML 解析的理由：真 APK 的 AndroidManifest.xml 是**二进制** AXML，
# ElementTree 解析不了；项目口径又禁止拉起 apktool/jadx 之类的外部进程，也不能
# 新增工具依赖。这里只实现本引擎真正需要的两个 chunk（STRING_POOL /
# START_ELEMENT），其余 chunk 跳过 —— 边界写在明面上，不假装覆盖整个 AXML 规范。
_AXML_MAGIC = b"\x03\x00\x08\x00"
_AXML_CHUNK_XML = 0x0003
_AXML_CHUNK_STRING_POOL = 0x0001
_AXML_CHUNK_START_ELEMENT = 0x0102
_AXML_CHUNK_END_ELEMENT = 0x0103
_AXML_NO_INDEX = 0xFFFFFFFF
_AXML_TYPE_STRING = 0x03
_AXML_TYPE_INT_DEC = 0x10
_AXML_TYPE_INT_HEX = 0x11
_AXML_TYPE_INT_BOOLEAN = 0x12
_AXML_UTF8_FLAG = 0x100

_EXPORTED_COMPONENT_TAGS = ("activity", "service", "receiver", "provider")
# Android 9（API 28）起 allowBackup 默认 false；targetSdk<29 且未显式声明时默认仍是
# true。只有**确知** targetSdk<29 才下这个结论，判不出就不报（见 _application_settings）。
_BACKUP_DEFAULT_ON_BELOW_SDK = 29

# 硬编码密钥扫描的条目口径：只扫"可能是文本/资源"的扩展名。classes.dex / *.so
# 不扫 —— DEX 里的字符串常量带长度前缀编码，按字节正则扫会跨字符串边界拼出
# "像密钥"的片段，那是伪命中温床。
_SECRET_ENTRY_SUFFIXES = (
    ".xml", ".json", ".js", ".txt", ".properties", ".smali", ".java", ".kt",
    ".gradle", ".html", ".plist", ".yaml", ".yml",
)
_SECRET_ENTRY_MAX_BYTES = 2 * 1024 * 1024
_SECRET_PATTERNS = (
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----")),
)
# 公开文档里的示例值（AWS 官方文档拿它演示），报出来就是纯噪音。
_SECRET_PLACEHOLDERS = frozenset({"AKIAIOSFODNN7EXAMPLE"})
_HTTP_ENDPOINT_RE = re.compile(r"http://[A-Za-z0-9][A-Za-z0-9.\-]{2,}")


def _uint_le(payload: bytes, pos: int, size: int) -> int:
    """小端无符号整数。

    用 int.from_bytes 而不是 struct.unpack_from：本模块的 AST 守卫禁止出现以
    "<" 开头的字符串常量（那是"按标记解析清单"的特征形状），而 struct 的格式串
    恰好长成那样。显式切片既满足守卫，也不引入第二套字节序口径。
    """
    chunk = payload[pos:pos + size]
    if len(chunk) != size:
        raise ValueError("truncated AXML payload at offset %d" % pos)
    return int.from_bytes(chunk, "little")


class _RawNode:
    """最小节点：只实现下游用到的 tag / get / iter。

    ElementTree 的 Element 与本类在这里可互换 —— 下游检查（application 设置、
    导出组件）因此不必为"AXML 解出的树"和"文本 XML 解出的树"写两套代码。
    """

    __slots__ = ("tag", "attrs", "children")

    def __init__(self, tag: str, attrs: Dict[str, str]) -> None:
        self.tag = tag
        self.attrs = attrs
        self.children: List["_RawNode"] = []

    def get(self, key: str, default: Any = None) -> Any:
        return self.attrs.get(key, default)

    def iter(self, tag: Optional[str] = None) -> Iterator["_RawNode"]:
        if tag is None or tag == self.tag:
            yield self
        for child in self.children:
            yield from child.iter(tag)


def _axml_u8_length(payload: bytes, pos: int) -> Tuple[int, int]:
    first = payload[pos]
    if first & 0x80:
        return ((first & 0x7F) << 8) | payload[pos + 1], pos + 2
    return first, pos + 1


def _axml_u16_length(payload: bytes, pos: int) -> Tuple[int, int]:
    first = _uint_le(payload, pos, 2)
    if first & 0x8000:
        second = _uint_le(payload, pos + 2, 2)
        return ((first & 0x7FFF) << 16) | second, pos + 4
    return first, pos + 2


def _axml_string_at(pool: List[str], index: int) -> str:
    if index == _AXML_NO_INDEX or index < 0 or index >= len(pool):
        return ""
    return pool[index]


def _axml_string_pool(payload: bytes, offset: int) -> List[str]:
    """解析 STRING_POOL chunk（UTF-8 与 UTF-16 两种编码都支持）。"""
    header_size = _uint_le(payload, offset + 2, 2)
    count = _uint_le(payload, offset + 8, 4)
    flags = _uint_le(payload, offset + 16, 4)
    strings_start = _uint_le(payload, offset + 20, 4)
    if count <= 0:
        return []
    base = offset + strings_start
    utf8 = bool(flags & _AXML_UTF8_FLAG)
    strings: List[str] = []
    for index in range(count):
        relative = _uint_le(payload, offset + header_size + index * 4, 4)
        pos = base + relative
        if utf8:
            _char_len, pos = _axml_u8_length(payload, pos)
            byte_len, pos = _axml_u8_length(payload, pos)
            strings.append(payload[pos:pos + byte_len].decode("utf-8", "replace"))
        else:
            char_len, pos = _axml_u16_length(payload, pos)
            strings.append(payload[pos:pos + char_len * 2].decode("utf-16-le", "replace"))
    return strings


def _axml_value(pool: List[str], raw_index: int, data_type: int, data: int) -> str:
    """typedValue -> 字符串。输出与未编译 XML 的属性字面量对齐（true / 1 / 33）。"""
    if data_type == _AXML_TYPE_STRING:
        return _axml_string_at(pool, data)
    if data_type == _AXML_TYPE_INT_BOOLEAN:
        return "true" if data else "false"
    if data_type == _AXML_TYPE_INT_DEC:
        return str(data - (1 << 32) if data >= (1 << 31) else data)
    if data_type in (_AXML_TYPE_INT_HEX, 0x04):
        return str(data)
    if raw_index != _AXML_NO_INDEX:
        return _axml_string_at(pool, raw_index)
    return str(data)


def _axml_start_element(payload: bytes, offset: int, pool: List[str]) -> _RawNode:
    name_index = _uint_le(payload, offset + 20, 4)
    attr_start = _uint_le(payload, offset + 24, 2)
    attr_size = _uint_le(payload, offset + 26, 2)
    attr_count = _uint_le(payload, offset + 28, 2)
    if attr_size <= 0:
        attr_size = 20
    attrs: Dict[str, str] = {}
    first_attr = offset + 16 + attr_start
    for index in range(attr_count):
        pos = first_attr + index * attr_size
        ns_index = _uint_le(payload, pos, 4)
        attr_index = _uint_le(payload, pos + 4, 4)
        raw_index = _uint_le(payload, pos + 8, 4)
        data_type = payload[pos + 15]
        data = _uint_le(payload, pos + 16, 4)
        name = _axml_string_at(pool, attr_index)
        ns = _axml_string_at(pool, ns_index) if ns_index != _AXML_NO_INDEX else ""
        # 属性键口径与 ElementTree 一致：带命名空间存 "{uri}name"，裸属性存原名 ——
        # _android_attr / _attr_any 因此对两种树行为相同。
        attrs["{%s}%s" % (ns, name) if ns else name] = _axml_value(pool, raw_index, data_type, data)
    return _RawNode(_axml_string_at(pool, name_index), attrs)


def _axml_parse(payload: bytes) -> Optional[_RawNode]:
    """最小 AXML -> _RawNode 树（跳过 resource map / namespace / CDATA chunk）。"""
    pool: List[str] = []
    root: Optional[_RawNode] = None
    stack: List[_RawNode] = []
    offset = 8  # ResXMLTree_header = type(2) + headerSize(2) + size(4)
    total = len(payload)
    while offset + 8 <= total:
        chunk_type = _uint_le(payload, offset, 2)
        chunk_size = _uint_le(payload, offset + 4, 4)
        if chunk_size < 8 or offset + chunk_size > total:
            break
        if chunk_type == _AXML_CHUNK_STRING_POOL and not pool:
            pool = _axml_string_pool(payload, offset)
        elif chunk_type == _AXML_CHUNK_START_ELEMENT:
            node = _axml_start_element(payload, offset, pool)
            if stack:
                stack[-1].children.append(node)
            elif root is None:
                root = node
            stack.append(node)
        elif chunk_type == _AXML_CHUNK_END_ELEMENT:
            if stack:
                stack.pop()
        offset += chunk_size
    return root


def _parse_xml_payload(payload: bytes) -> Optional[Any]:
    """ZIP 条目字节 -> 节点树。二进制 AXML 走自研解析，未编译文本走 ElementTree。"""
    if not payload:
        return None
    if payload.startswith(_AXML_MAGIC):
        return _axml_parse(payload)
    if len(payload) >= 2 and int.from_bytes(payload[:2], "little") == _AXML_CHUNK_XML:
        return _axml_parse(payload)
    return ET.fromstring(payload.decode("utf-8-sig", "replace"))


def _attr_any(element: Any, name: str) -> str:
    """先按 android: 命名空间读，再读裸属性名。

    network_security_config 的 cleartextTrafficPermitted 是**裸属性**，清单里的
    debuggable / exported 则是 android: 命名空间属性 —— 同一个名字两种形态都要认。
    """
    value = _android_attr(element, name)
    if value:
        return value
    try:
        raw = element.get(name)
    except Exception:  # noqa: BLE001 - 节点替身可能没有 get，容错但不掩盖上游判定
        return ""
    return "" if raw is None else str(raw)


def _is_true(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in _TRUTHY


def _mask_secret(token: str) -> str:
    """证据打码：只保留前后 4 个字符，中间固定 8 个星号。"""
    text = str(token or "")
    if len(text) <= 8:
        return "*" * len(text)
    return text[:4] + "*" * 8 + text[-4:]


def _artifact_text(payload: bytes) -> str:
    """ZIP 条目 -> 可正则扫的文本：二进制 AXML 取字符串池，其余按 UTF-8 忽略错误解码。"""
    if not payload:
        return ""
    if payload.startswith(_AXML_MAGIC):
        try:
            return "\n".join(_axml_string_pool(payload, 8))
        except Exception:  # noqa: BLE001 - 池坏了就退回字节解码，不静默丢条目
            pass
    return payload.decode("utf-8", "ignore")


def _walk_strings(value: Any, depth: int = 0) -> Iterator[str]:
    """递归收集 plist 里的字符串（dict 的 key 与 value 都算）。"""
    if depth > 12:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str):
                yield key
            yield from _walk_strings(item, depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk_strings(item, depth + 1)


def _lookup_value(value: Any, key: str, depth: int = 0) -> Any:
    """递归按 key 取值：get-task-allow 在真 IPA 里常位于 entitlements 子字典。"""
    if depth > 12:
        return None
    if isinstance(value, dict):
        for item_key, item in value.items():
            if str(item_key).lower() == key.lower():
                return item
            found = _lookup_value(item, key, depth + 1)
            if found is not None:
                return found
    elif isinstance(value, (list, tuple)):
        for item in value:
            found = _lookup_value(item, key, depth + 1)
            if found is not None:
                return found
    return None


def _http_endpoints(value: Any, limit: int = 5) -> List[str]:
    """Info.plist 里出现的 http:// 明文端点（去重、限量、保持出现顺序）。"""
    endpoints: List[str] = []
    for text in _walk_strings(value):
        for match in _HTTP_ENDPOINT_RE.finditer(text):
            endpoint = match.group(0).rstrip(".")
            if endpoint not in endpoints:
                endpoints.append(endpoint)
                if len(endpoints) >= limit:
                    return endpoints
    return endpoints


def _android_attr(element, name: str) -> str:
    """读 android:<name> 属性，缺失返回空串（绝不抛）。"""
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

    def _manifest_findings(self, path: Path, artifact_url: str, archive: Optional[zipfile.ZipFile] = None) -> List[Dict[str, Any]]:
        """解析 AndroidManifest.xml。

        三条读数路径，顺序固定、互为兜底（真 APK 与文本清单都能解析）：

        1. pyaxmlparser 的 Element API（真 APK 首选，属性读取是命名空间限定的）；
        2. 自研 AXML 解析（pyaxmlparser 缺失、或它读不出清单时，直接读 ZIP 字节）；
        3. 文本 XML（未编译清单 / 测试样本）。

        分两段 try：**标量元数据**（包名/版本/SDK/权限）与**清单结构**（application
        设置、导出组件）互不牵连 —— 任何一段失败都不得把另一段已经收到的 findings 丢掉。
        初版是一个大 try 包到底，except 里直接 return []，于是清单结构一崩，
        前面收好的包名与全部权限一起消失（真 APK 实测：13/74 条权限 -> 0 条）。
        """
        raw_root = self._raw_manifest(path, archive)
        try:
            from pyaxmlparser import APK
        except ImportError:
            self._warning("pyaxmlparser", "Android APK manifest parsing")
            return self._manifest_from_raw(raw_root, artifact_url)
        try:
            apk = APK(str(path))
        except Exception as exc:  # noqa: BLE001
            logger.warning("mobile_static: APK could not be opened by pyaxmlparser: %s", exc)
            if raw_root is not None:
                return self._manifest_from_raw(raw_root, artifact_url)
            return [
                self._finding(
                    artifact_url, "mobile_manifest_unavailable", "AndroidManifest.xml",
                    f"pyaxmlparser failed to open the artifact: {exc}", "Info",
                )
            ]

        findings: List[Dict[str, Any]] = []
        target_sdk: Optional[int] = None

        # ---- First section: Scalar metadata + permissions (item-by-item fault tolerance, single failure does not affect others) ----
        scalar_ok = False
        try:
            package = apk.get_package() or ""
            if not package and raw_root is not None:
                package = _attr_any(raw_root, "package")
            package = package or "unknown"
            target_sdk = self._target_sdk_hint(raw_root, apk.get_target_sdk_version())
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

        # ---- Second section: Manifest structure (Element API; failure does not affect findings already received) ----
        try:
            manifest = apk.get_android_manifest_xml()
            if manifest is None:
                # 文本清单 / pyaxmlparser 读不了的清单：这里退回 ZIP 字节，而不是
                # 直接宣布"清单不存在"（那是把可解析样本误判成缺失）。
                manifest = raw_root
            if manifest is None:
                logger.warning("mobile_static: AndroidManifest.xml not present in the artifact")
                findings.append(
                    self._finding(
                        artifact_url, "mobile_manifest_unavailable", "AndroidManifest.xml",
                        "the artifact exposes no AndroidManifest.xml", "Info",
                    )
                )
            else:
                findings.extend(self._application_settings(manifest, artifact_url, target_sdk))
                findings.extend(self._exported_components(manifest, artifact_url))
        except Exception as exc:  # noqa: BLE001
            # Visible signal: The fact that the manifest structure was not parsed must leave a trace, cannot be silently degraded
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

    def _raw_manifest(self, path: Path, archive: Optional[zipfile.ZipFile] = None) -> Optional[Any]:
        """纯离线读 ZIP 里的 AndroidManifest.xml（二进制 AXML 或未编译文本）。

        失败必须留 WARNING：调用方据此决定"退回原始解析"还是"宣布清单缺失"。
        """
        try:
            if archive is not None:
                payload = archive.read("AndroidManifest.xml")
            else:
                with zipfile.ZipFile(path) as handle:
                    payload = handle.read("AndroidManifest.xml")
        except KeyError:
            logger.warning("mobile_static: AndroidManifest.xml not present in the artifact")
            return None
        except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
            logger.warning("mobile_static: AndroidManifest.xml could not be read: %s", exc)
            return None
        try:
            node = _parse_xml_payload(payload)
        except Exception as exc:  # noqa: BLE001
            logger.warning("mobile_static: raw AndroidManifest.xml parsing failed: %s", exc)
            return None
        if node is None:
            logger.warning("mobile_static: AndroidManifest.xml is empty")
        return node

    @staticmethod
    def _target_sdk_hint(manifest: Any, fallback: Any) -> Optional[int]:
        """targetSdk 取值：清单 uses-sdk 优先，pyaxmlparser 标量兜底，判不出返回 None。

        判不出就**不下结论**（隐式 allowBackup 只在确知 <29 时成立），拒绝用默认值
        假装知道 —— 那会把 Medium 变成噪音。
        """
        try:
            for element in manifest.iter("uses-sdk"):
                raw = _android_attr(element, "targetSdkVersion")
                if raw:
                    return int(str(raw).strip())
        except Exception:  # noqa: BLE001 - 清单替身可能没有 iter
            return None
        try:
            return int(str(fallback).strip())
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _raw_permissions(manifest: Any) -> List[Tuple[str, str]]:
        """从原始清单读 uses-permission（短名, 全名）列表。"""
        out: List[Tuple[str, str]] = []
        try:
            for element in manifest.iter("uses-permission"):
                name = _android_attr(element, "name")
                if name:
                    out.append((name.rsplit(".", 1)[-1], name))
        except Exception as exc:  # noqa: BLE001
            logger.warning("mobile_static: raw permission list unavailable: %s", exc)
        return out

    @classmethod
    def _manifest_from_raw(cls, raw_root: Optional[Any], artifact_url: str) -> List[Dict[str, Any]]:
        """pyaxmlparser 不可用/读不出清单时的**离线**兜底：结论全部来自 ZIP 字节。"""
        if raw_root is None:
            return [
                cls._finding(
                    artifact_url, "mobile_manifest_unavailable", "AndroidManifest.xml",
                    "the artifact exposes no parsable AndroidManifest.xml", "Info",
                )
            ]
        package = _attr_any(raw_root, "package") or "unknown"
        target_sdk = cls._target_sdk_hint(raw_root, None)
        findings = [
            cls._finding(
                artifact_url, "mobile_manifest", "manifest",
                "package={p}; targetSdk={t}; source=raw-zip".format(
                    p=package, t=target_sdk if target_sdk is not None else "unknown",
                ),
            )
        ]
        findings.extend(
            cls._finding(
                artifact_url, "mobile_permission", short,
                f"permission={permission}; dangerous={'yes' if short in _DANGEROUS_PERMISSIONS else 'no'}",
                "Medium" if short in _DANGEROUS_PERMISSIONS else "Info",
            )
            for short, permission in cls._raw_permissions(raw_root)
        )
        findings.extend(cls._application_settings(raw_root, artifact_url, target_sdk))
        findings.extend(cls._exported_components(raw_root, artifact_url))
        return findings

    @staticmethod
    def _application_settings(manifest, artifact_url: str, target_sdk: Optional[int] = None) -> List[Dict[str, Any]]:
        """application 上的安全相关开关（判据见模块 docstring）。

        走 Element API / _RawNode：android:debuggable="true" 这类属性在 lxml 里是
        **属性**，不是字符串片段；用子串匹配既读不到，也会被注释/引号变体骗过。

        这里**故意不吞异常**：解析失败由 _manifest_findings 统一转成
        mobile_manifest_unavailable 可见信号。内层各自 except: pass 会让
        清单结构整个崩掉却什么都不说 —— 那正是"静默降级"。

        allowBackup 的**隐式开启**只在 targetSdk 确知且 < 29 时下结论：清单没写
        uses-sdk、pyaxmlparser 也没读到，就**不报**（拿默认值猜会把 Medium 变成噪音）。
        """
        applications = list(manifest.iter("application"))
        if not applications:
            return []
        app = applications[0]
        findings = [
            MobileStaticEngine._finding(
                artifact_url, "mobile_application_setting", attr,
                f"android:{attr}={_android_attr(app, attr)}", severity,
            )
            for attr, severity in (
                ("usesCleartextTraffic", "Medium"),
                ("debuggable", "High"),
                ("allowBackup", "Medium"),
            )
            if str(_android_attr(app, attr)).strip().lower() in _TRUTHY
        ]
        if (
            not _android_attr(app, "allowBackup")
            and target_sdk is not None
            and target_sdk < _BACKUP_DEFAULT_ON_BELOW_SDK
        ):
            findings.extend([
                MobileStaticEngine._finding(
                    artifact_url, "mobile_application_setting", "allowBackup",
                    f"android:allowBackup not declared; targetSdk={target_sdk} "
                    f"(<{_BACKUP_DEFAULT_ON_BELOW_SDK}) implies android:allowBackup=true",
                    "Medium",
                )
            ])
        return findings

    @staticmethod
    def _exported_components(manifest, artifact_url: str) -> List[Dict[str, Any]]:
        """导出组件（按组件计数，逐条给出 type）。

        * android:exported="true" 且**无** android:permission => High（无门槛对外可达）；
        * android:exported="true" 但有 android:permission => 不报：权限闸门存在，
          它是否能被绕过是**动态**结论，静态阶段不下；
        * 隐式导出（Android 12 之前：带 intent-filter 且未声明 exported）=> Medium。

        同样**故意不吞异常**（理由见 _application_settings）。
        """
        findings: List[Dict[str, Any]] = []
        for tag in _EXPORTED_COMPONENT_TAGS:
            for element in manifest.iter(tag):
                explicit = _android_attr(element, "exported")
                has_filter = any(True for _ in element.iter("intent-filter"))
                name = _android_attr(element, "name") or "unknown"
                if _android_attr(element, "permission"):
                    continue
                if explicit.lower() in _TRUTHY:
                    findings.extend([
                        MobileStaticEngine._finding(
                            artifact_url, "mobile_exported_component", name,
                            f"type={tag}; android:exported={explicit}; android:permission=absent",
                            "High",
                        )
                    ])
                elif not explicit and has_filter:
                    findings.extend([
                        MobileStaticEngine._finding(
                            artifact_url, "mobile_exported_component", name,
                            f"type={tag}; implicitly exported (intent-filter present, "
                            f"android:exported not declared); android:permission=absent",
                            "Medium",
                        )
                    ])
        return findings

    def _native_findings(self, names: List[str], artifact_url: str) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        for name in names:
            if not (name.startswith("lib/") and name.endswith(".so")):
                continue
            parts = name.split("/")
            abi = parts[1] if len(parts) > 2 else "unknown"
            findings.extend([
                self._finding(artifact_url, "mobile_native_library", name, f"abi={abi}; path={name}")
            ])
        return findings

    def _android_artifact_findings(self, archive: zipfile.ZipFile, artifact_url: str) -> List[Dict[str, Any]]:
        """Android 侧的深度检查：network_security_config + 硬编码密钥。"""
        findings: List[Dict[str, Any]] = []
        findings.extend(self._network_security_findings(archive, artifact_url))
        findings.extend(self._hardcoded_secret_findings(archive, artifact_url))
        return findings

    def _network_security_findings(self, archive: zipfile.ZipFile, artifact_url: str) -> List[Dict[str, Any]]:
        """network_security_config 里全域放开明文流量（base-config）。

        只认 base-config：domain-config 属于"逐域名放开"，要判断它是否真的生效还
        需要与清单引用、域名清单交叉，静态阶段不下结论 —— 宁可漏，不造。
        解析失败必须留 WARNING（否则"0 命中"会被误读成"配置很安全"）。
        """
        findings: List[Dict[str, Any]] = []
        try:
            candidates = [
                name for name in archive.namelist()
                if name.lower().endswith(".xml") and "network_security" in name.lower()
            ]
        except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
            logger.warning("mobile_static: network security config listing failed: %s", exc)
            return findings
        for name in candidates:
            try:
                node = _parse_xml_payload(archive.read(name))
            except Exception as exc:  # noqa: BLE001 - 单条目坏掉不拖垮整份审计
                logger.warning("mobile_static: network security config %s could not be parsed: %s", name, exc)
                continue
            if node is None:
                logger.warning("mobile_static: network security config %s is empty", name)
                continue
            for base in node.iter("base-config"):
                value = _attr_any(base, "cleartextTrafficPermitted")
                if str(value).strip().lower() in _TRUTHY:
                    findings.extend([
                        self._finding(
                            artifact_url, "mobile_network_security_config", name,
                            f'entry={name}; <base-config cleartextTrafficPermitted="{value}"> '
                            f"allows cleartext app-wide",
                            "Medium",
                        )
                    ])
        return findings

    def _hardcoded_secret_findings(self, archive: zipfile.ZipFile, artifact_url: str) -> List[Dict[str, Any]]:
        """strings.xml / 源码里的硬编码密钥（Google API Key / AWS AKID / 私钥）。

        证据**打码**：只留前后 4 字符。同一个密钥在多个条目里出现只报一条
        （parameter 相同即同一条结论），避免把"同一个密钥被复制 5 份"刷成 5 条 High。
        """
        findings: List[Dict[str, Any]] = []
        seen = set()
        try:
            candidates = [
                name for name in archive.namelist()
                if name.lower().endswith(_SECRET_ENTRY_SUFFIXES)
            ]
        except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
            logger.warning("mobile_static: secret scan could not list archive entries: %s", exc)
            return findings
        for name in candidates:
            try:
                info = archive.getinfo(name)
                if info.file_size > _SECRET_ENTRY_MAX_BYTES:
                    logger.warning(
                        "mobile_static: entry %s (%d bytes) skipped by secret scan size cap",
                        name, info.file_size,
                    )
                    continue
                text = _artifact_text(archive.read(name))
            except Exception as exc:  # noqa: BLE001 - 单条目读坏不拖垮整份审计
                logger.warning("mobile_static: entry %s could not be read for secret scan: %s", name, exc)
                continue
            for label, pattern in _SECRET_PATTERNS:
                for match in pattern.finditer(text):
                    token = match.group(0)
                    if token in _SECRET_PLACEHOLDERS or "EXAMPLE" in token.upper():
                        continue
                    if (label, token) in seen:
                        continue
                    seen.add((label, token))
                    findings.extend([
                        self._finding(
                            artifact_url, "mobile_hardcoded_secret", f"{label}:{_mask_secret(token)}",
                            f"entry={name}; kind={label}; masked={_mask_secret(token)}",
                            "High",
                        )
                    ])
        return findings

    def _ios_findings(self, archive: zipfile.ZipFile, artifact_url: str) -> List[Dict[str, Any]]:
        """iOS IPA 的 Info.plist 静态判据（plistlib，二进制/文本 plist 都吃）。"""
        try:
            names = archive.namelist()
        except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
            logger.warning("mobile_static: IPA entry listing failed: %s", exc)
            return []
        plist_name = next(
            (n for n in names if n.startswith("Payload/") and n.replace("\\", "/").endswith(".app/Info.plist")), ""
        )
        if not plist_name:
            plist_name = next((n for n in names if n.endswith("Info.plist")), "")
        if not plist_name:
            logger.warning("mobile_static: IPA artifact contains no Info.plist")
            return [
                self._finding(
                    artifact_url, "mobile_manifest_unavailable", "Info.plist",
                    "the artifact exposes no Payload/*.app/Info.plist", "Info",
                )
            ]
        try:
            info = plistlib.loads(archive.read(plist_name))
        except Exception as exc:  # noqa: BLE001
            logger.warning("mobile_static: Info.plist parsing failed: %s", exc)
            return [
                self._finding(
                    artifact_url, "mobile_manifest_unavailable", "Info.plist",
                    f"plistlib failed to parse {plist_name}: {exc}", "Info",
                )
            ]
        if not isinstance(info, dict):
            logger.warning("mobile_static: Info.plist root is not a dictionary")
            return [
                self._finding(
                    artifact_url, "mobile_manifest_unavailable", "Info.plist",
                    f"{plist_name} root is not a dictionary", "Info",
                )
            ]
        findings: List[Dict[str, Any]] = []
        ats = info.get("NSAppTransportSecurity")
        if isinstance(ats, dict):
            if _is_true(ats.get("NSAllowsArbitraryLoads")):
                findings.extend([
                    self._finding(
                        artifact_url, "mobile_ios_app_transport", "NSAllowsArbitraryLoads",
                        f"entry={plist_name}; NSAppTransportSecurity.NSAllowsArbitraryLoads=true "
                        f"(ATS disabled app-wide)",
                        "High",
                    )
                ])
        else:
            endpoints = _http_endpoints(info)
            if endpoints:
                findings.extend([
                    self._finding(
                        artifact_url, "mobile_ios_app_transport", "NSAppTransportSecurity",
                        f"entry={plist_name}; NSAppTransportSecurity missing; cleartext endpoints="
                        + ", ".join(endpoints),
                        "Medium",
                    )
                ])
        if _is_true(info.get("UIFileSharingEnabled")):
            findings.extend([
                self._finding(
                    artifact_url, "mobile_ios_file_sharing", "UIFileSharingEnabled",
                    f"entry={plist_name}; UIFileSharingEnabled=true (Documents exposed via iTunes/Finder)",
                    "Low",
                )
            ])
        if _is_true(_lookup_value(info, "get-task-allow")):
            findings.extend([
                self._finding(
                    artifact_url, "mobile_ios_debug_entitlement", "get-task-allow",
                    f"entry={plist_name}; get-task-allow=true (debug build, attachable by a debugger)",
                    "High",
                )
            ])
        return findings

    @staticmethod
    def _dedupe_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """同一 artifact 内同一结论只留第一条（type + parameter + severity 为键）。

        同一个导出组件被三条路径各报一次是纯噪音；跨 artifact 的区分由 url 里的
        sha256 负责，不归这里管。
        """
        kept: List[Dict[str, Any]] = []
        seen = set()
        for finding in findings:
            key = (finding.get("type"), finding.get("parameter"), finding.get("severity"))
            if key in seen:
                continue
            seen.add(key)
            kept.extend([finding])
        return kept

    async def scan(self, target: str, session, **kwargs) -> List[Dict[str, Any]]:
        if not target:
            logger.warning("mobile_static: no APK artifact supplied")
            return []
        path = Path(os.fspath(target)).expanduser()
        if not path.is_file():
            logger.warning("mobile_static: artifact does not exist or is not a file: %s", path)
            return []
        suffix = path.suffix.lower()
        if suffix not in (".apk", ".ipa") or not zipfile.is_zipfile(path):
            logger.warning("mobile_static: artifact is not a valid APK/IPA archive: %s", path)
            return []
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        artifact_url = f"artifact://sha256/{digest}/{path.name}"
        findings: List[Dict[str, Any]] = []
        try:
            with zipfile.ZipFile(path) as archive:
                names = archive.namelist()
                if suffix == ".ipa":
                    findings.extend(self._ios_findings(archive, artifact_url))
                else:
                    findings.extend(self._manifest_findings(path, artifact_url, archive))
                    findings.extend(self._android_artifact_findings(archive, artifact_url))
        except (OSError, zipfile.BadZipFile) as exc:
            logger.warning("mobile_static: APK archive parsing failed: %s", exc)
            return []
        findings.extend(self._native_findings(names, artifact_url))
        try:
            import androguard  # noqa: F401
        except ImportError:
            self._warning("androguard", "DEX/APK bytecode analysis")
        findings = self._dedupe_findings(findings)
        if findings:
            return findings
        kind = "mobile_apk" if suffix == ".apk" else "mobile_ipa"
        return [self._finding(artifact_url, kind, path.name, f"sha256={digest}; entries={len(names)}")]
