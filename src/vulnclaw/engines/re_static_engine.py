"""Offline static reverse-engineering for local PE, ELF, Mach-O, APK and DEX artifacts.

本引擎只读本地样本，不做任何网络或设备请求。

格式覆盖由两条独立通路构成：

* **元数据通路**：按文件头魔数分发到 pefile（PE）/ pyelftools（ELF）/
  pyaxmlparser + androguard + zipfile（APK、DEX）/ LIEF（Mach-O）。
* **指令级通路**：利用 Capstone 对可执行节进行**有界**反汇编，提取反调试/特权
  指令的**助记符**命中，以及指令操作数里的密码学常量。

  这条通路的**能力边界**（写清楚，避免自我宣称超过实际）：

  * 只做**线性反汇编**（`skipdata=True`）：数据与代码混杂时会错位解码，**会有漏报**；
  * 只认**助记符**：`ptrace` 是 libc 函数名（汇编里表现为 `call`/`bl`/`svc`），
    不是 x86/ARM 助记符 ⇒ **本通路识别不了 ptrace 反调试**，那需要另走导入符号表
    （PE 导入表 / ELF `.dynsym`）；
  * 只读**指令操作数里的立即数**：放在 `.rodata`/`.rdata` 中、经基址相对寻址加载的
    常量表（真实密码学实现绝大多数是这个形态）**扫不到**；
  * 识别不了动态解密/自修改代码（SMC、加壳），因为本引擎遵守"只读不执行"。
* **签名通路**：YARA-X 对*任何*样本做规则匹配（与格式无关）。
"""

from __future__ import annotations

import collections
import hashlib
import os
import re
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from vulnclaw.core.logger import logger
from vulnclaw.engines.base import BaseEngine

__all__ = ["REStaticEngine"]

MAGIC_PE = b"MZ"
MAGIC_ELF = bytes.fromhex("7f454c46")
MAGIC_DEX = bytes.fromhex("6465780a")
MAGIC_MACHO = (
    bytes.fromhex("cffaedfe"),
    bytes.fromhex("cefaedfe"),
    bytes.fromhex("feedfacf"),
    bytes.fromhex("feedface"),
)
MAGIC_MACHO_FAT = bytes.fromhex("cafebabe")

_APK_MARKERS = ("AndroidManifest.xml", "classes.dex", "resources.arsc")
DEFAULT_YARA_RULES_DIR = Path("thirdparty") / "yara_rules"
_YARA_RULE_SUFFIXES = (".yar", ".yara", ".rule")

# ==========================================
# ==========================================
MAX_DISASM_SECTIONS = 5
MAX_INSTR_PER_SECTION = 50000
MAX_HITS_PER_RULE = 10

_DISASM_RULES = {
    # ---------------- x86 / x64 ----------------
    "cpuid": ("AntiAnalysis", "VM/Sandbox evasion via CPUID", "Low"),
    "rdtsc": ("AntiAnalysis", "Timing check via RDTSC", "Low"),
    "int3":  ("AntiDebug", "Software breakpoint (int3)", "Info"),
    "hlt":   ("Privileged", "Halt instruction", "Medium"),
    "in":    ("Privileged", "I/O port read", "Medium"),
    "out":   ("Privileged", "I/O port write", "Medium"),
    "wrmsr": ("Privileged", "Write Model Specific Register", "High"),
    # ---------------- ARM / AArch64 ----------------
    #
    "bkpt":  ("AntiDebug", "Software breakpoint (ARM bkpt)", "Info"),
    "brk":   ("AntiDebug", "Software breakpoint (AArch64 brk)", "Info"),
    "udf":   ("AntiDebug", "Permanently undefined instruction (trap)", "Info"),
}

#
_CRYPTO_CONSTANTS = {
    0xEDB88320: ("Crypto", "CRC32 reflected polynomial", "Info"),
    0x9E3779B9: ("Crypto", "TEA/XTEA magic constant (golden ratio)", "Info"),
}
_HEX_IMMEDIATE = re.compile(r"-?0x[0-9a-fA-F]+")

# 'AES feature' may output unfounded hits in the report, violating the 'evidence must be real' rule.


class REStaticEngine(BaseEngine):
    """Extract lightweight, evidence-bearing metadata from a local artifact."""

    name = "re_static"
    description = "Offline static analysis of PE, ELF, Mach-O, APK, and DEX artifacts (metadata + YARA signatures + Disassembly)"
    priority_params: List[str] = []
    max_payloads = 0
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

    # ==========================================
    # ==========================================
    def _get_cs_arch_mode(self, fmt: str, machine: Any) -> Tuple[Optional[int], Optional[int]]:
        """将各格式的机器码映射为 Capstone 的架构与模式。判不出绝不瞎猜。"""
        try:
            import capstone
        except ImportError:
            return None, None

        if fmt == "PE":
            if machine == 0x14c:
                return capstone.CS_ARCH_X86, capstone.CS_MODE_32
            if machine == 0x8664:
                return capstone.CS_ARCH_X86, capstone.CS_MODE_64
            if machine == 0x1c0:
                return capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM
            if machine == 0xaa64:
                return capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM
        elif fmt == "ELF":
            arch, cls = machine
            if arch == "x86":
                return capstone.CS_ARCH_X86, capstone.CS_MODE_32
            if arch == "x64":
                return capstone.CS_ARCH_X86, capstone.CS_MODE_64
            if arch == "ARM":
                return capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM
            if arch == "AArch64":
                return capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM
        elif fmt == "MACHO":
            # The implementation details of enumeration are fragile; normalize to int first before comparison: LIEF may change in the future.
            cpu = getattr(machine, "value", machine)
            try:
                cpu = int(cpu)
            except (TypeError, ValueError):
                return None, None
            if cpu == 7:
                return capstone.CS_ARCH_X86, capstone.CS_MODE_32
            if cpu == 16777223:
                return capstone.CS_ARCH_X86, capstone.CS_MODE_64
            if cpu == 12:
                return capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM
            if cpu == 16777228:
                return capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM
        return None, None

    def _extract_exec_sections(self, fmt: str, parsed_obj: Any) -> List[Tuple[str, int, bytes]]:
        """跨格式提取可执行节。严格依赖标志位，不依赖节名。"""
        sections = []
        try:
            if fmt == "PE":
                image_base = getattr(parsed_obj.OPTIONAL_HEADER, "ImageBase", 0)
                for s in parsed_obj.sections:
                    if s.Characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                        name = s.Name.rstrip(bytes(1)).decode("ascii", "replace")
                        sections.append((name, image_base + s.VirtualAddress, s.get_data()))
            elif fmt == "ELF":
                for s in parsed_obj.iter_sections():
                    if s["sh_flags"] & 0x4:  # SHF_EXECINSTR
                        sections.append((s.name, s["sh_addr"], s.data()))
            elif fmt == "MACHO":
                for s in parsed_obj.sections:
                    if s.flags & (0x80000000 | 0x00000400):
                        sections.append((s.name, s.virtual_address, bytes(s.content)))
        except Exception as exc:  # noqa: BLE001
            logger.warning("re_static: failed to extract executable sections for %s: %s", fmt, exc)
        return sections

    def _disasm_slice(self, fmt: str, parsed_obj: Any, machine: Any, artifact_url: str) -> List[Dict]:
        """执行有界反汇编并产出带地址证据的 findings。"""
        try:
            import capstone
        except ImportError:
            self._warning("capstone", "Instruction-level disassembly")
            return []

        cs_arch, cs_mode = self._get_cs_arch_mode(fmt, machine)
        if cs_arch is None:
            logger.warning("re_static: architecture %s (fmt=%s) not supported or unknown; disassembly skipped", machine, fmt)
            return []

        try:
            md = capstone.Cs(cs_arch, cs_mode)
            md.skipdata = True
        except Exception as exc:  # noqa: BLE001
            logger.warning("re_static: capstone initialization failed: %s", exc)
            return []

        sections = self._extract_exec_sections(fmt, parsed_obj)
        findings = []

        # ⚠️ The upper limit itself is **retained** - bounded work is part of the design, not a limit to be removed.
        if len(sections) > MAX_DISASM_SECTIONS:
            findings.append(self._finding(
                artifact_url, "re_disasm_summary", "(sections)",
                f"sections_total={len(sections)}; sections_analyzed={MAX_DISASM_SECTIONS}; "
                f"truncated=True; dropped={len(sections) - MAX_DISASM_SECTIONS}"
            ))

        for sec_name, va, data in sections[:MAX_DISASM_SECTIONS]:
            if not data:
                continue
            
            total_instr = 0
            failed_decode = 0
            truncated = False
            rule_hits = collections.defaultdict(list)

            # ⚠️ The order of counting and the upper limit must be 'check the upper limit first, then count':
            # `test_instruction_limit_truncation` will necessarily fail - delivered code has never been run.
            for i in md.disasm(data, va):
                if total_instr >= MAX_INSTR_PER_SECTION:
                    truncated = True
                    break
                total_instr += 1

                # skipdata's pseudo-instructions (id == 0) are considered decoding failures.
                if i.id == 0:
                    failed_decode += 1
                    continue

                if i.mnemonic in _DISASM_RULES:
                    cat, desc, sev = _DISASM_RULES[i.mnemonic]
                    rule_hits[(cat, i.mnemonic, desc, sev)].append(f"0x{i.address:x}: {i.mnemonic} {i.op_str}")

                for raw in _HEX_IMMEDIATE.findall(i.op_str or ""):
                    try:
                        value = int(raw, 16) & 0xFFFFFFFF
                    except ValueError:  # pragma: no cover - findall only produces valid hexadecimal outputs
                        continue
                    if value in _CRYPTO_CONSTANTS:
                        cat, desc, sev = _CRYPTO_CONSTANTS[value]
                        rule_hits[(cat, f"Crypto_{value:#010x}", desc, sev)].append(
                            f"0x{i.address:x}: {i.mnemonic} {i.op_str}"
                        )

            findings.append(self._finding(
                artifact_url, "re_disasm_summary", sec_name,
                f"va=0x{va:x}; total_analyzed={total_instr}; failed_decode={failed_decode}; "
                f"truncated={truncated}"
            ))

            for (cat, rule_name, desc, sev), hits in rule_hits.items():
                evidence = f"desc={desc}; hits={len(hits)}; samples=[" + " | ".join(hits[:MAX_HITS_PER_RULE]) + "]"
                findings.append(self._finding(
                    artifact_url, "re_disasm_rule_hit", f"{sec_name}_{cat}_{rule_name}",
                    evidence, severity=sev
                ))

        return findings

    def _safe_disasm(self, fmt: str, parsed_obj: Any, machine: Any, artifact_url: str) -> List[Dict]:
        """反汇编切片的**故障隔离**包装 —— 新能力绝不允许把老能力拉下水。

        `_disasm_slice` 是在 `_parse_pe`/`_parse_elf`/`_parse_macho` **各自的
        `try` 块内部**被调用的。而它内部只对 capstone 初始化做了 try/except，
        **反汇编主循环没有**：一旦主循环抛出任何异常（畸形节偏移、底层解码器
        故障等），异常会冒泡到父解析器的 `except Exception`，父解析器直接
        `return []` —— 连同**已经算好的** `re_pe_metadata` / `re_elf_metadata` /
        `re_macho_metadata` 一起丢掉。

        指令级分析只是**附加情报**；它的失败绝不该让基础元数据变成不可用。
        """
        try:
            return self._disasm_slice(fmt, parsed_obj, machine, artifact_url)
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "re_static: disassembly slice for %s failed (metadata unaffected): %s", fmt, exc
            )
            return []

    # ==========================================
    # ==========================================
    def _parse_pe(self, data: bytes, artifact_url: str) -> List[Dict]:
        try:
            import pefile
        except ImportError:
            self._warning("pefile", "PE metadata parsing")
            return []
        try:
            pe = pefile.PE(data=data, fast_load=True)
            machine = getattr(pe.FILE_HEADER, "Machine", None)
            sections = [s.Name.rstrip(bytes(1)).decode("ascii", "replace") for s in pe.sections]
            findings = [self._finding(artifact_url, "re_pe_metadata", "PE", f"machine={machine}; sections={','.join(sections)}")]
            findings.extend(self._safe_disasm("PE", pe, machine, artifact_url))
            return findings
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
            findings = [self._finding(artifact_url, "re_elf_metadata", "ELF", f"class={elf.elfclass}; sections={','.join(sections[:40])}")]
            arch_tuple = (elf.get_machine_arch(), elf.elfclass)
            findings.extend(self._safe_disasm("ELF", elf, arch_tuple, artifact_url))
            return findings
        except Exception as exc:  # noqa: BLE001
            logger.warning("re_static: ELF parsing failed: %s", exc)
            return []

    def _lief_binary(self, path: Path) -> Tuple[Any, Any]:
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
        return str(getattr(binary, "format", "")).rsplit(".", 1)[-1]

    def _parse_macho(self, path: Path, artifact_url: str) -> List[Dict]:
        lief, binary = self._lief_binary(path)
        # ⚠️ These two must be **separated** in judgment, not combined into `if lief is None or binary is None`:
        # `lief is None` indicates 'dependency not installed' (silent skip is acceptable),
        # `binary is None` means 'installed but this sample cannot be parsed' - this must be **visible**,
        # otherwise 'magic number like Mach-O but no result' is **silent downgrade**.
        # Caught on the spot by the existing guard `test_macho_magic_lief_cannot_parse_is_visible`.
        if lief is None:
            return []
        if binary is None:
            logger.warning("re_static: Mach-O magic present but LIEF could not parse %s", path)
            return []
        if self._lief_format_name(binary) != "MACHO":
            logger.warning("re_static: magic looked like Mach-O but LIEF reports %s: %s", binary.format, path)
            return []
        header = getattr(binary, "header", None)
        cpu = getattr(header, "cpu_type", None)
        ftype = getattr(header, "file_type", None)
        bits = 64 if getattr(header, "is_64bit", False) else 32
        libs = [str(x) for x in (getattr(binary, "libraries", None) or [])]
        evidence = f"cpu_type={cpu}; file_type={ftype}; bits={bits}; libraries={len(libs)}"
        if libs:
            evidence += f" ({','.join(libs[:8])})"
        findings = [self._finding(artifact_url, "re_macho_metadata", "MachO", evidence)]
        findings.extend(self._safe_disasm("MACHO", binary, cpu, artifact_url))
        return findings

    def _parse_go_buildinfo(self, data: bytes, artifact_url: str) -> List[Dict]:
        """Go buildinfo module table -> dependency list -> KB verdict (2026-10-17).

        WHY: Go embeds its dependency tree INTO the binary (buildinfo section,
        format: dep<TAB><module><TAB><version><TAB><h1:hash>). That is not an HTTP
        response body, so the three existing KB signatures (Maven/PyPI/npm) can
        never see it => supply-chain vulns in Go build artifacts were COMPLETELY
        invisible before this. We extract the module table into text and hand it
        to the existing component_hits signature (builtin.py go(KB)), reusing the
        whole KB pipeline.

        Read-only, never executes the sample. No buildinfo => empty (no noise).
        """
        out: List[Dict] = []
        try:
            _rx = re.compile(rb"(?:^|\n)(dep|mod)\t([^\t\n\r]+)\t(v[0-9][^\t\n\r]*)")
            rows = _rx.findall(data)
            if not rows:
                return out
            lines = []
            for _kind, _mod, _ver in rows:
                try:
                    lines.append(
                        _kind.decode("utf-8", "replace") + "\t"
                        + _mod.decode("utf-8", "replace") + "\t"
                        + _ver.decode("utf-8", "replace")
                    )
                except Exception:  # noqa: BLE001 - [parse_toler] A single buildinfo record is skipped if corrupted
                    continue
            text = "\n".join(lines)
            if not text:
                return out
            try:
                from vulnclaw.core.vulnspec.builtin import BUILTIN_SPECS
            except Exception:  # noqa: BLE001 - [parse_toler] Return collected results when built-in spec import fails
                return out
            _seen = set()
            for _spec in BUILTIN_SPECS:
                if getattr(_spec, "category", "") != "component":
                    continue
                _dr = getattr(_spec, "detect", None)
                _hits = _dr.component_hits(text) if _dr is not None else []
                # The 4th tuple of `component_hits` is the severity of **this dependency itself** (may be an empty string).
                # ValueError: too many values to unpack, breaks the entire dependency audit path.
                for _lib, _cve, _evidence, *_extra in _hits:
                    _key = (_lib, _cve)
                    if _key in _seen:
                        continue
                    _seen.add(_key)
                    out.append(self._finding(
                        artifact_url,
                        "re_go_vulnerable_dependency",
                        _lib,
                        "artifact; " + str(_evidence),
                        severity="High",
                        cve=_cve,
                    ))
            if not out and rows:
                out.append(self._finding(
                    artifact_url,
                    "re_go_dependencies",
                    "go-modules",
                    "go modules=%d; no KB match" % len(rows),
                    severity="Info",
                ))
        except Exception as _exc:  # noqa: BLE001 - [default_val] See below P0 fix comments: debug logs must not disrupt the main process.
            # The ledger records 'engine failure' with no actual cause in a single log (actual test reproduction in health check report P0).
            logger.debug("re_static: go buildinfo parse failed: %s", _exc)
        return out


    def _hardening_findings(self, path: Path, artifact_url: str) -> List[Dict]:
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
                artifact_url, "re_binary_hardening", fmt,
                f"missing={'+'.join(missing)}; is_pie={is_pie}; has_nx={has_nx}",
                severity="Low",
            )
        ]

    @staticmethod
    def _resolve_rules_dir(rules_dir: Optional[Any]) -> Path:
        candidate = Path(rules_dir) if rules_dir else DEFAULT_YARA_RULES_DIR
        if candidate.is_absolute():
            return candidate
        cwd_based = Path.cwd() / candidate
        if cwd_based.is_dir():
            return cwd_based
        try:
            repo_root = Path(__file__).resolve().parents[3]
        except IndexError:  # pragma: no cover
            return cwd_based
        repo_based = repo_root / candidate
        return repo_based if repo_based.is_dir() else cwd_based

    @staticmethod
    def _yara_rule_files(rules_dir: Path) -> List[Path]:
        if not rules_dir.is_dir():
            return []
        return sorted(p for p in rules_dir.rglob("*") if p.is_file() and p.suffix.lower() in _YARA_RULE_SUFFIXES)

    def _parse_yara(self, data: bytes, artifact_url: str, rules_dir: Optional[Any]) -> List[Dict]:
        try:
            import yara_x
        except ImportError:
            self._warning("yara-x", "YARA signature matching")
            return []
        directory = self._resolve_rules_dir(rules_dir)
        files = self._yara_rule_files(directory)
        if not files:
            logger.info("re_static: no YARA rule files under %s; signature matching skipped", directory)
            return []
        compiler = yara_x.Compiler()
        rejected: List[str] = []
        for rule_file in files:
            try:
                source = rule_file.read_text(encoding="utf-8", errors="replace")
                compiler.add_source(source, origin=str(rule_file))
            except Exception as exc:  # noqa: BLE001
                rejected.append(rule_file.name)
                logger.warning("re_static: YARA rule file rejected %s: %s", rule_file, exc)
        if rejected:
            logger.warning("re_static: %d/%d YARA rule file(s) rejected", len(rejected), len(files))
        try:
            compiled = compiler.build()
            results = compiled.scan(data)
        except Exception as exc:  # noqa: BLE001
            logger.warning("re_static: YARA scan failed: %s", exc)
            return []
        findings: List[Dict] = []
        for rule in results.matching_rules:
            identifier = str(getattr(rule, "identifier", "<unnamed>"))
            namespace = str(getattr(rule, "namespace", "default"))
            hits: List[str] = []
            for pattern in getattr(rule, "patterns", None) or []:
                pid = str(getattr(pattern, "identifier", "?"))
                for match in getattr(pattern, "matches", None) or []:
                    hits.append(f"{pid}@{getattr(match, 'offset', 0)}+{getattr(match, 'length', 0)}")
            evidence = f"rule={identifier}; namespace={namespace}"
            if hits:
                evidence += f"; matches={','.join(hits[:8])}"
            findings.append(self._finding(artifact_url, "re_yara_match", identifier, evidence, severity="Medium"))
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
            logger.warning("re_static: archive is not an APK, %s entries: %s", len(names), path)
            return findings
        dexes = [name for name in names if name.lower().endswith(".dex")]
        findings.append(self._finding(artifact_url, "re_apk_metadata", "APK", f"entries={len(names)}; markers={','.join(markers)}; dex_files={len(dexes)}"))
        for dex in dexes[:20]:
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
            
        # **All static findings collected from this sample are cleared together**, the ledger only records 'engine failure',
        # with no actual cause in a single log. This is the same kind of defect as the NameError at line 488 in this file.
        # Fix: each section is independent, try separately - if one fails, only its own output is discarded, others continue normally.
        for _label, _fn in (
            ("hardening", lambda: self._hardening_findings(path, artifact_url)),
            ("go_buildinfo", lambda: self._parse_go_buildinfo(data, artifact_url)),
            ("yara", lambda: self._parse_yara(data, artifact_url, kwargs.get("yara_rules_dir"))),
        ):
            try:
                findings.extend(_fn() or [])
            except Exception as exc:  # noqa: BLE001 - segment parsing failure should not reset the rest of the output
                logger.warning(
                    "re_static: %s 解析失败（其余解析结果保留）%s: %s",
                    _label, type(exc).__name__, exc,
                )
        
        if not findings:
            findings.append(self._finding(artifact_url, "re_artifact_metadata", path.suffix.lower() or "artifact", f"sha256={digest}; bytes={len(data)}"))
        return findings
