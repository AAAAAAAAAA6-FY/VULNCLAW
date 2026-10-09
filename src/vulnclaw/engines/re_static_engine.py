"""Offline static reverse-engineering for local PE, ELF, Mach-O, APK and DEX artifacts.

本引擎只读本地样本，不做任何网络或设备请求。

格式覆盖由两条独立通路构成：

* **元数据通路**：按文件头魔数分发到 pefile（PE）/ pyelftools（ELF）/
  pyaxmlparser + androguard + zipfile（APK、DEX）/ **LIEF（Mach-O）**。
* **签名通路**：**YARA-X** 对*任何*样本做规则匹配（与格式无关），规则来自
  可配置的规则目录；未装 yara-x 或没有规则时该项能力关闭，但都以可见日志声明，
  不会静默假装做过匹配。
"""

from __future__ import annotations

import hashlib
import os
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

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
# Mach-O 家族（按文件里实际出现的字节序写）：
#   cf fa ed fe = MH_MAGIC_64    小端 64 位，现代 macOS/iOS 二进制的实际开头
#   ce fa ed fe = MH_MAGIC       小端 32 位
#   fe ed fa cf = MH_CIGAM_64    大端 64 位
#   fe ed fa ce = MH_CIGAM       大端 32 位
MAGIC_MACHO = (
    bytes.fromhex("cffaedfe"),
    bytes.fromhex("cefaedfe"),
    bytes.fromhex("feedfacf"),
    bytes.fromhex("feedface"),
)
# FAT_MAGIC（universal binary：一个文件里装多架构切片）。
# ⚠️ 它**同时**是 Java class 文件的魔数，所以 _parse_macho 绝不能只看魔数就下结论，
# 必须用 LIEF 的 binary.format 复核（见 _parse_macho 内的二次确认）。
MAGIC_MACHO_FAT = bytes.fromhex("cafebabe")

# APK 是 zip 容器，靠这几项把它与普通 zip/jar 区分开，避免误标成 APK。
_APK_MARKERS = ("AndroidManifest.xml", "classes.dex", "resources.arsc")

# YARA-X 规则目录。默认相对仓库根；也可由 scan(..., yara_rules_dir=...) 覆盖。
# 刻意**不做成 settings 字段**：这是一项"用户自备数据"的开关，不是运行期配置，
# 加进 settings 只会让设置面继续膨胀。
DEFAULT_YARA_RULES_DIR = Path("thirdparty") / "yara_rules"
_YARA_RULE_SUFFIXES = (".yar", ".yara", ".rule")


class REStaticEngine(BaseEngine):
    """Extract lightweight, evidence-bearing metadata from a local artifact."""

    name = "re_static"
    description = "Offline static analysis of PE, ELF, Mach-O, APK, and DEX artifacts (metadata + YARA signatures)"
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

    def _lief_binary(self, path: Path) -> Tuple[Any, Any]:
        """用 LIEF 解析样本，返回 ``(lief 模块, binary)``。

        LIEF 对无法识别的输入**返回 None 而不是抛异常**（实测：空文件、4KB 随机字节
        都得到 None），所以"解析失败"必须靠返回值判断，不能只靠 try/except。
        未装 LIEF 时返回 ``(None, None)`` 并留下可见告警 —— 不静默降级。
        """
        try:
            import lief
        except ImportError:
            self._warning("lief", "Mach-O metadata and binary hardening checks")
            return None, None
        try:
            return lief, lief.parse(str(path))
        except Exception as exc:  # noqa: BLE001
            logger.warning("re_static: LIEF parsing failed for %s: %s", path, exc)
            return lief, None

    @staticmethod
    def _lief_format_name(binary: Any) -> str:
        """取 ``binary.format`` 的短名（``"PE"`` / ``"ELF"`` / ``"MACHO"`` / …）。

        ⚠️ 实测：枚举**不在模块顶层**（``lief.FORMATS`` 会 AttributeError），
        ``binary.format`` 的 ``str()`` 才是稳定的 ``\"FORMATS.<NAME>\"`` 形式。
        所以这里按字符串短名比较，不依赖枚举挂在哪一层。
        """
        return str(getattr(binary, "format", "")).rsplit(".", 1)[-1]

    def _parse_macho(self, path: Path, artifact_url: str) -> List[Dict]:
        lief, binary = self._lief_binary(path)
        if lief is None:
            return []
        if binary is None:
            logger.warning("re_static: Mach-O magic present but LIEF could not parse %s", path)
            return []
        if self._lief_format_name(binary) != "MACHO":
            # FAT_MAGIC(cafebabe) 与 Java class 文件魔数相同；魔数像 Mach-O 而 LIEF
            # 报的是别的格式时，绝不能冒充 Mach-O 结论 —— 这正是本仓库的头号缺陷族
            # 「声明支持但从未真正接线」的入口。
            logger.warning("re_static: magic looked like Mach-O but LIEF reports %s: %s", binary.format, path)
            return []
        header = getattr(binary, "header", None)
        # ⚠️ 实测字段名：Mach-O 用 cpu_type / file_type（**没有** machine_type）；
        # PE 用 machine；ELF 用 machine_type。三种格式三个名字，不能想当然。
        cpu = getattr(header, "cpu_type", None)
        ftype = getattr(header, "file_type", None)
        bits = 64 if getattr(header, "is_64bit", False) else 32
        libs = [str(x) for x in (getattr(binary, "libraries", None) or [])]
        evidence = f"cpu_type={cpu}; file_type={ftype}; bits={bits}; libraries={len(libs)}"
        if libs:
            evidence += f" ({','.join(libs[:8])})"
        return [self._finding(artifact_url, "re_macho_metadata", "MachO", evidence)]

    def _hardening_findings(self, path: Path, artifact_url: str) -> List[Dict]:
        """跨格式加固检查：LIEF 对 PE / ELF / Mach-O 给同一对 ``is_pie`` / ``has_nx``。

        缺 ASLR 或缺 DEP 是真安全信号（不是纯元数据），所以单列一条 finding 而不是
        塞进各格式的元数据串里 —— 元数据是 Info，加固缺失给 Low。
        """
        lief, binary = self._lief_binary(path)
        if lief is None or binary is None:
            return []
        fmt = self._lief_format_name(binary)
        if fmt not in ("PE", "ELF", "MACHO"):
            return []
        try:
            is_pie = bool(binary.is_pie)
            has_nx = bool(binary.has_nx)
        except Exception as exc:  # noqa: BLE001
            logger.warning("re_static: hardening check failed for %s: %s", path, exc)
            return []
        missing = [name for name, ok in (("ASLR/PIE", is_pie), ("DEP/NX", has_nx)) if not ok]
        if not missing:
            return []
        return [
            self._finding(
                artifact_url,
                "re_binary_hardening",
                fmt,
                f"missing={'+'.join(missing)}; is_pie={is_pie}; has_nx={has_nx}",
                severity="Low",
            )
        ]

    @staticmethod
    def _resolve_rules_dir(rules_dir: Optional[Any]) -> Path:
        """把规则目录解析成绝对路径：先按调用方给的（或默认的）相对 CWD 找，
        找不到再按**仓库根**找 —— 否则从别的目录启动时规则会莫名其妙失效。"""
        candidate = Path(rules_dir) if rules_dir else DEFAULT_YARA_RULES_DIR
        if candidate.is_absolute():
            return candidate
        cwd_based = Path.cwd() / candidate
        if cwd_based.is_dir():
            return cwd_based
        # __file__ = <repo>/src/vulnclaw/engines/re_static_engine.py ⇒ parents[3] = <repo>
        try:
            repo_root = Path(__file__).resolve().parents[3]
        except IndexError:  # pragma: no cover - 只可能在非常规打包布局下发生
            return cwd_based
        repo_based = repo_root / candidate
        return repo_based if repo_based.is_dir() else cwd_based

    @staticmethod
    def _yara_rule_files(rules_dir: Path) -> List[Path]:
        if not rules_dir.is_dir():
            return []
        return sorted(
            p for p in rules_dir.rglob("*") if p.is_file() and p.suffix.lower() in _YARA_RULE_SUFFIXES
        )

    def _parse_yara(self, data: bytes, artifact_url: str, rules_dir: Optional[Any]) -> List[Dict]:
        try:
            import yara_x
        except ImportError:
            self._warning("yara-x", "YARA signature matching")
            return []
        directory = self._resolve_rules_dir(rules_dir)
        files = self._yara_rule_files(directory)
        if not files:
            # 与 nuclei-templates 同待遇：规则包由用户自备，目录不存在**不是缺陷**，
            # 只是这项能力当前关闭。用 info 而不是 warning，避免每次扫描都刷告警
            # （真正的缺陷是"规则在但用不了"，见下面两处 warning）。
            logger.info("re_static: no YARA rule files under %s; signature matching skipped", directory)
            return []
        # 实测：默认构造下 compiler.add_source(坏规则) 会**立刻抛** CompileError，
        # 但已加入的好规则仍然保留、build() 照常成功 ⇒ 逐文件 try/except 就能做到
        # "丢坏规则、保好规则"，同时把被拒的文件名逐条告警出来。
        # 刻意**不用** Compiler(ignore_invalid_rules=True)：实测那样会连 errors() 都变空，
        # 坏规则被完全静默吞掉 —— 那正是本仓库反复打击的"静默失败"。
        compiler = yara_x.Compiler()
        rejected: List[str] = []
        for rule_file in files:
            try:
                source = rule_file.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                rejected.append(rule_file.name)
                logger.warning("re_static: YARA rule file unreadable %s: %s", rule_file, exc)
                continue
            try:
                compiler.add_source(source, origin=str(rule_file))
            except Exception as exc:  # noqa: BLE001 - yara_x.CompileError
                rejected.append(rule_file.name)
                logger.warning("re_static: YARA rule file rejected %s: %s", rule_file, exc)
        if rejected:
            logger.warning(
                "re_static: %d/%d YARA rule file(s) under %s rejected and skipped: %s",
                len(rejected),
                len(files),
                directory,
                ",".join(rejected),
            )
        try:
            compiled = compiler.build()
        except Exception as exc:  # noqa: BLE001
            logger.warning("re_static: YARA rules under %s failed to compile: %s", directory, exc)
            return []
        try:
            results = compiled.scan(data)
        except Exception as exc:  # noqa: BLE001
            logger.warning("re_static: YARA scan failed: %s", exc)
            return []
        findings: List[Dict] = []
        for rule in results.matching_rules:
            identifier = str(getattr(rule, "identifier", "<unnamed>"))
            namespace = str(getattr(rule, "namespace", "default"))
            tags = [str(t) for t in (getattr(rule, "tags", None) or [])]
            hits: List[str] = []
            for pattern in getattr(rule, "patterns", None) or []:
                pid = str(getattr(pattern, "identifier", "?"))
                for match in getattr(pattern, "matches", None) or []:
                    hits.append(f"{pid}@{getattr(match, 'offset', 0)}+{getattr(match, 'length', 0)}")
            evidence = f"rule={identifier}; namespace={namespace}"
            if tags:
                evidence += f"; tags={','.join(tags)}"
            if hits:
                evidence += f"; matches={','.join(hits[:8])}"
            findings.append(
                self._finding(artifact_url, "re_yara_match", identifier, evidence, severity="Medium")
            )
        return findings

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
        elif data.startswith(MAGIC_MACHO) or data.startswith(MAGIC_MACHO_FAT):
            findings.extend(self._parse_macho(path, artifact_url))
        elif zipfile.is_zipfile(path):
            findings.extend(self._parse_apk(path, data, artifact_url))
        else:
            logger.warning("re_static: unrecognized artifact format: %s", path)
        # 加固检查与签名匹配都不依赖上面的格式分发：前者跨 PE/ELF/Mach-O 复用一份实现，
        # 后者与格式完全无关（任意文件都可能命中规则）。
        findings.extend(self._hardening_findings(path, artifact_url))
        findings.extend(self._parse_yara(data, artifact_url, kwargs.get("yara_rules_dir")))
        if not findings:
            findings.append(self._finding(artifact_url, "re_artifact_metadata", path.suffix.lower() or "artifact", f"sha256={digest}; bytes={len(data)}"))
        return findings
