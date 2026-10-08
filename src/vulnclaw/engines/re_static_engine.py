"""Offline static reverse-engineering for local PE, ELF, APK and DEX artifacts."""

from __future__ import annotations

import hashlib
import os
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from vulnclaw.core.logger import logger
from vulnclaw.engines.base import BaseEngine

__all__ = ["REStaticEngine"]

# 用 bytes.fromhex 声明文件魔数，避免任何反斜杠转义。
# 历史教训：本文件初版把 ELF/DEX 魔数写成双反斜杠形式（b"\\x7fELF" / b"dex\\n"），
# 它们分别是 6 个和 5 个字面字符，永远不可能匹配真实文件头，
# 于是整个 ELF/DEX 分支成了不可达的死代码 —— 「声明支持」但从未接线。
MAGIC_PE = b"MZ"
MAGIC_ELF = bytes.fromhex("7f454c46")  # 0x7f 'E' 'L' 'F'
MAGIC_DEX = bytes.fromhex("6465780a")  # 'd' 'e' 'x' '\n'
# APK 是 zip 容器，靠这几项把它与普通 zip/jar 区分开，避免误标成 APK。
_APK_MARKERS = ("AndroidManifest.xml", "classes.dex", "resources.arsc")


class REStaticEngine(BaseEngine):
    """Extract lightweight, evidence-bearing metadata from a local artifact."""

    name = "re_static"
    description = "Offline static analysis of PE, ELF, APK, and DEX artifacts"
    priority_params: List[str] = []
    max_payloads = 0
    # 样本型引擎：只吃本地样本路径，不吃 URL。
    # 置 True ⇒ 覆盖率兜底池会**跳过**它（否则每轮扫描都会拿 URL 调它，逐条告警，
    # 且在覆盖率统计里伪装成"RE 能力已覆盖"）。见 `base.py` 该字段的注释。
    requires_artifact = True

    async def check(
        self,
        url: str,
        param: str,
        normal_resp: Tuple[int, str, Dict],
        parsed_query: str,
        session,
        **kwargs,
    ) -> Optional[Dict]:
        """The engine is scan-only; HTTP checks are intentionally unsupported."""
        return None

    @staticmethod
    def _warning(package: str, capability: str) -> None:
        logger.warning("re_static: missing dependency %s; %s unavailable", package, capability)

    @staticmethod
    def _finding(url: str, kind: str, parameter: str, evidence: str, **extra) -> Dict:
        finding = {
            "url": url,
            "method": "STATIC",
            "type": kind,
            "parameter": parameter,
            "severity": "Info",
            "confidence": "High",
            "evidence": evidence,
        }
        finding.update(extra)
        return finding

    def _parse_pe(self, data: bytes, artifact_url: str) -> List[Dict]:
        try:
            import pefile
        except ImportError:
            self._warning("pefile", "PE metadata parsing")
            return []
        try:
            pe = pefile.PE(data=data, fast_load=True)
            machine = getattr(pe.FILE_HEADER, "Machine", None)
            # 必须用 bytes(1)（单个 NUL 字节），不要写成 b"\x00" 的字面转义形式：
            # 本仓库曾把双反斜杠形式当成 NUL 字节写进源码，实际它是 4 个字面字符
            # （反斜杠、x、0、0），rstrip 完全不起作用，节名尾部会残留 NUL。
            sections = [s.Name.rstrip(bytes(1)).decode("ascii", "replace") for s in pe.sections]
            return [self._finding(artifact_url, "re_pe_metadata", "PE", f"machine={machine}; sections={','.join(sections)}")]
        except Exception as exc:  # noqa: BLE001
            logger.warning("re_static: PE parsing failed: %s", exc)
            return []

    def _parse_elf(self, data: bytes, artifact_url: str) -> List[Dict]:
        try:
            from elftools.elf.elffile import ELFFile
            import io
        except ImportError:
            self._warning("pyelftools", "ELF metadata parsing")
            return []
        try:
            elf = ELFFile(io.BytesIO(data))
            sections = [s.name for s in elf.iter_sections() if s.name]
            return [self._finding(artifact_url, "re_elf_metadata", "ELF", f"class={elf.elfclass}; sections={','.join(sections[:40])}")]
        except Exception as exc:  # noqa: BLE001
            logger.warning("re_static: ELF parsing failed: %s", exc)
            return []

    def _parse_apk(self, path: Path, data: bytes, artifact_url: str) -> List[Dict]:
        findings: List[Dict] = []
        try:
            with zipfile.ZipFile(path) as archive:
                names = archive.namelist()
        except (zipfile.BadZipFile, OSError) as exc:
            logger.warning("re_static: APK archive parsing failed: %s", exc)
            return findings
        markers = [m for m in _APK_MARKERS if m in names]
        if not markers:
            # 普通 zip/jar 不是 APK，不能冒充 APK 结论（原版对任意 zip 都报 re_apk_metadata）。
            logger.warning("re_static: archive is not an APK (no AndroidManifest.xml/classes.dex/resources.arsc), %s entries: %s", len(names), path)
            return findings
        dexes = [name for name in names if name.lower().endswith(".dex")]
        findings.append(self._finding(artifact_url, "re_apk_metadata", "APK", f"entries={len(names)}; markers={','.join(markers)}; dex_files={len(dexes)}"))
        for dex in dexes[:20]:
            # 每个 DEX 单独一条：parameter 承载路径，多个 DEX 不会塌成一条。
            findings.append(self._finding(artifact_url, "re_dex_metadata", dex, f"embedded DEX entry: {dex}"))
        try:
            from pyaxmlparser import APK
            manifest = APK(str(path)).get_android_manifest_xml()
            if manifest:
                findings.append(self._finding(artifact_url, "re_apk_manifest", "AndroidManifest.xml", "Android manifest parsed with pyaxmlparser"))
        except ImportError:
            self._warning("pyaxmlparser", "APK manifest parsing")
        except Exception as exc:  # noqa: BLE001
            logger.warning("re_static: APK manifest parsing failed: %s", exc)
        return findings

    def _parse_dex(self, data: bytes, artifact_url: str) -> List[Dict]:
        try:
            import androguard  # noqa: F401
        except ImportError:
            self._warning("androguard", "DEX metadata parsing")
            return []
        version = data[4:7].decode("ascii", "replace") if len(data) >= 7 else "unknown"
        return [self._finding(artifact_url, "re_dex_metadata", "DEX", f"DEX header version={version}")]

    async def scan(self, target: str, session, **kwargs) -> List[Dict]:
        """Scan a local artifact path without making network or device requests."""
        if not target:
            logger.warning("re_static: no artifact supplied; static analysis not performed")
            return []
        path = Path(os.fspath(target)).expanduser()
        if not path.is_file():
            logger.warning("re_static: artifact does not exist or is not a file: %s", path)
            return []
        try:
            data = path.read_bytes()
        except OSError as exc:
            logger.warning("re_static: cannot read artifact %s: %s", path, exc)
            return []
        digest = hashlib.sha256(data).hexdigest()
        artifact_url = f"artifact://sha256/{digest}/{path.name}"
        findings: List[Dict] = []
        if data.startswith(MAGIC_PE):
            findings.extend(self._parse_pe(data, artifact_url))
        elif data.startswith(MAGIC_ELF):
            findings.extend(self._parse_elf(data, artifact_url))
        elif data.startswith(MAGIC_DEX):
            findings.extend(self._parse_dex(data, artifact_url))
        elif zipfile.is_zipfile(path):
            findings.extend(self._parse_apk(path, data, artifact_url))
        else:
            logger.warning("re_static: unrecognized artifact format: %s", path)
        if not findings:
            findings.append(self._finding(artifact_url, "re_artifact_metadata", path.suffix.lower() or "artifact", f"sha256={digest}; bytes={len(data)}"))
        return findings
