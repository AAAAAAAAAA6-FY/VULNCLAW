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
# 反汇编切片：有界工作常量与规则表
# ==========================================
MAX_DISASM_SECTIONS = 5
MAX_INSTR_PER_SECTION = 50000
MAX_HITS_PER_RULE = 10

_DISASM_RULES = {
    # ---------------- x86 / x64 ----------------
    # 反调试与反分析
    "cpuid": ("AntiAnalysis", "VM/Sandbox evasion via CPUID", "Low"),
    "rdtsc": ("AntiAnalysis", "Timing check via RDTSC", "Low"),
    "int3":  ("AntiDebug", "Software breakpoint (int3)", "Info"),
    # 特权与异常指令 (用户态出现通常可疑)
    "hlt":   ("Privileged", "Halt instruction", "Medium"),
    "in":    ("Privileged", "I/O port read", "Medium"),
    "out":   ("Privileged", "I/O port write", "Medium"),
    "wrmsr": ("Privileged", "Write Model Specific Register", "High"),
    # ---------------- ARM / AArch64 ----------------
    # ARM 上**不存在** cpuid/rdtsc/hlt/in/out/wrmsr，断点也不是 int3。
    # 没有下面这几条时，ARM/AArch64 样本的规则命中率**恒为 0** —— 等于
    # "声明支持 ARM 反汇编、却一条 ARM 规则都没有"，是典型的假覆盖。
    #
    # 刻意**不收** `mrs`/`msr`/`svc`：它们在正常 ARM 代码里极其常见
    # （`mrs x0, tpidr_el0`、`svc #0` 就是普通系统调用），收进来只会制造噪声，
    # 而噪声就是假证据。
    "bkpt":  ("AntiDebug", "Software breakpoint (ARM bkpt)", "Info"),
    "brk":   ("AntiDebug", "Software breakpoint (AArch64 brk)", "Info"),
    "udf":   ("AntiDebug", "Permanently undefined instruction (trap)", "Info"),
}

# 键是**整数**（32 位），不是字符串 —— 理由见 _disasm_slice 里的匹配逻辑。
#
# ⚠️ 2026-10-10 实测更正：**原注释陈述的机制是假的**。Capstone 对 imm32 立即数
#   **一律印无符号正数十六进制**，从不印负数 ——
#   实测 `B8 FF FF FF FF` 印成 `mov eax, 0xffffffff`（**不是** `mov eax, -1`）；
#   `b9 b9 79 37 9e` 印成 `mov ecx, 0x9e3779b9`（32 位与 64 位结果完全一致）。
#   负号印法**只出现在符号扩展的 imm8**（`83 /0 ib`，取值 −128…127），
#   **装不下 32 位常量**。
#   ⇒ 原来那两条 "negative rendering" 条目（0x61C88647 / 0x12477CE0）
#     **既永远抓不到真实输入，又是唯一的假阳性来源**：任何含正数 `0x61c88647`
#     （字节 `47 86 C8 61`，**不是** delta 的 `B9 79 37 9E`）的样本都会被误报。
#   ⇒ **两条都已删除**，本表只收真值一种印法（删掉不损失任何能力）
_CRYPTO_CONSTANTS = {
    0xEDB88320: ("Crypto", "CRC32 reflected polynomial", "Info"),
    0x9E3779B9: ("Crypto", "TEA/XTEA magic constant (golden ratio)", "Info"),
}
# 从指令操作数里扒十六进制立即数（解析成整数再比较，**不做子串匹配**）。
# `-?` 是**纯防御**：将来若 Capstone 真产出负号印法，`int('-0x61c88647', 16) & 0xFFFFFFFF`
# 会归一到真值 `0x9E3779B9` ⇒ 仍然命中。
# ⛔ **绝不许**因此把上面删掉的"负印法"条目加回表里 —— 那会把假阳性带回来。
_HEX_IMMEDIATE = re.compile(r"-?0x[0-9a-fA-F]+")

# 这里原本还有一条 `"0x63636363": ("Crypto", "AES S-box characteristic")` —— **已删除**。
# 它是**假证据**：AES 的 S-box 是一张 256 字节的置换表（首字节 0x63，后接
# 0x7c,0x77,0x7b…），而 `0x63636363` 只是四个连续的 0x63，在 ASCII 里就是 "cccc"，
# 在内存填充、字符串常量和普通局部变量初始化里随处可见。把 "cccc" 定性成
# "AES 特征"会在报告里输出**毫无事实依据的命中**，违反"证据必须真实"这条底线。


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
    # 新增：指令级反汇编切片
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
            # LIEF 的 `header.cpu_type` 返回**枚举**（`lief.MachO.Header.CPU_TYPE`），
            # 不是裸 int。**实测（LIEF 1.0.0）**：它当前是 IntEnum 语义，
            # `CPU_TYPE.X86 == 7` 为真、`int(CPU_TYPE.X86) == 7` 也成立，
            # ⇒ 直接比较**现在是能 work 的**，这不是活缺陷。
            # 但依赖枚举的实现细节是脆的，先归一到 int 再比：将来 LIEF 换成
            # 不兼容 int 的枚举时不会**静默**变成"Mach-O 反汇编恒不可达"。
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
                # 原注释把 0x80000000 标成 `S_ATTR_SOME_INSTRUCTIONS`，**标错了**。
                # 实测 LIEF 1.0.0 的 `lief.MachO.Section.FLAGS`：
                #     PURE_INSTRUCTIONS = 0x80000000   （`__text` 用的是这个）
                #     SOME_INSTRUCTIONS = 0x00000400   （"含少量指令"的节用的是这个）
                # 只取 0x80000000 会漏掉后者，故取两者的并集。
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
            md.skipdata = True  # 允许跳过坏字节，防止遇到数据直接中断
        except Exception as exc:  # noqa: BLE001
            logger.warning("re_static: capstone initialization failed: %s", exc)
            return []

        sections = self._extract_exec_sections(fmt, parsed_obj)
        findings = []

        # R5-2（2026-10-10 补）：节数上限此前是**静默**的 —— 一个带 9 个可执行节的样本
        # 只有 5 个被分析，而 summary 里 `truncated=False`，调用者**无法区分**
        # "这个样本本来就只有 5 个可执行节"和"有 9 个但我只看了 5 个"
        # （返回值不是可观测量）。这里如实报出总数/已分析数/丢弃数。
        # ⚠️ 上限本身**保留** —— 有界工作是设计的一部分，不是要拆掉的限制。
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

            # 遍历指令。
            # ⚠️ 计数与上限的**先后顺序**必须是"先判上限、后计数"：
            #   原实现是先 `+= 1` 再比 `> MAX`，于是第 MAX+1 条指令会被**计数**
            #   然后才 break ⇒ `total_analyzed` 恒比真实分析条数多 1
            #   （实测 `total_analyzed=50001` 而 MAX=50000）。这也让作者自己交的
            #   `test_instruction_limit_truncation` 必然失败 —— 交付了从未跑过的代码。
            for i in md.disasm(data, va):
                if total_instr >= MAX_INSTR_PER_SECTION:
                    truncated = True
                    break
                total_instr += 1

                # skipdata 产生的伪指令 (id == 0) 视为解码失败
                if i.id == 0:
                    failed_decode += 1
                    continue

                # 1. 匹配敏感指令
                if i.mnemonic in _DISASM_RULES:
                    cat, desc, sev = _DISASM_RULES[i.mnemonic]
                    rule_hits[(cat, i.mnemonic, desc, sev)].append(f"0x{i.address:x}: {i.mnemonic} {i.op_str}")

                # 2. 匹配密码学常量。
                #    ⚠️ 不能用 `const in i.op_str` 这种子串匹配 —— 理由**只有误报一条**：
                #      任何恰好**含**该子串的偏移量/地址都会被当成密码学常量命中。
                #      （2026-10-10 更正：**漏报不是理由** —— Capstone 对 imm32 一律印
                #        正数十六进制，不存在"负号印法"；原注释那条理由陈述的是假机制，
                #        见 _CRYPTO_CONSTANTS 上方的实测记录。）
                #    改为把操作数里的十六进制立即数**解析成整数**、按 32 位掩码归一后查表。
                for raw in _HEX_IMMEDIATE.findall(i.op_str or ""):
                    try:
                        value = int(raw, 16) & 0xFFFFFFFF
                    except ValueError:  # pragma: no cover - findall 只产出合法十六进制
                        continue
                    if value in _CRYPTO_CONSTANTS:
                        cat, desc, sev = _CRYPTO_CONSTANTS[value]
                        rule_hits[(cat, f"Crypto_{value:#010x}", desc, sev)].append(
                            f"0x{i.address:x}: {i.mnemonic} {i.op_str}"
                        )

            # 产出该节的概况 finding
            findings.append(self._finding(
                artifact_url, "re_disasm_summary", sec_name,
                f"va=0x{va:x}; total_analyzed={total_instr}; failed_decode={failed_decode}; "
                f"truncated={truncated}"
            ))

            # 产出该节命中的规则 finding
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
    # 现有解析器（已接入反汇编切片）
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
            # 接入反汇编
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
            # 接入反汇编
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
        # ⚠️ 这两条必须**分开**判断，不能并成 `if lief is None or binary is None`：
        #    `lief is None` 是"依赖没装"（静默跳过可以接受），
        #    `binary is None` 是"装了、但这只样本解析不了"——这一条**必须可见**，
        #    否则"魔数像 Mach-O 却什么结果都没有"就是**静默降级**。
        #    gemini 的重写把两者并成了一条判断，顺手删掉了下面这条诊断消息，
        #    被既有守卫 `test_macho_magic_lief_cannot_parse_is_visible` 当场抓住。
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
        # 接入反汇编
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
                except Exception:  # noqa: BLE001 - [parse_toler] 单条 buildinfo 记录坏了只跳过该条
                    continue
            text = "\n".join(lines)
            if not text:
                return out
            try:
                from vulnclaw.core.vulnspec.builtin import BUILTIN_SPECS
            except Exception:  # noqa: BLE001 - [parse_toler] 内置 spec 导入失败时返回已收集结果
                return out
            _seen = set()
            for _spec in BUILTIN_SPECS:
                if getattr(_spec, "category", "") != "component":
                    continue
                _dr = getattr(_spec, "detect", None)
                _hits = _dr.component_hits(text) if _dr is not None else []
                # `component_hits` 的元组第 4 位是**该依赖自身**的严重度（可能为空串）。
                # 这里用星号收尾而不是定长解包：定长会在元组再加字段时直接
                # `ValueError: too many values to unpack`，把整条依赖审计路打瘸。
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
        except Exception as _exc:  # noqa: BLE001 - [default_val] 见下方 P0 修复注释：调试日志不得炸主流程
            # 2026-10-26 P0（体检报告复核）：原为 `logging.getLogger(__name__).debug(...)`
            # 但本模块只 `from vulnclaw.core.logger import logger`，从未 `import logging`
            # ⇒ except 处理器自己抛 NameError ⇒ "就地容错"变成"把异常抛出去"，
            # 调用点 scan():648 又不在 try 内 ⇒ 该样本**已收集的全部静态 finding 清零**，
            # 账本记"引擎失败"而真实原因一条日志都没有（体检报告 P0 实测复现）。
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
            
        # 2026-10-26 P0（体检报告复核）：三个 `extend` 此前**裸调**、无独立保护。
        # 病灶：其中任一个抛异常（例如 YARA 规则目录不可读、Go buildinfo 解析遇到
        # 畸形段）都会让异常冲出 `scan()` ⇒ 调用点 `scan():648` 不在 try 内 ⇒
        # **本样本已收集的全部静态 finding 一起清零**，账本只记"引擎失败"，
        # 真实原因一条日志都没有。这与本文件 :488 那个 NameError 是同一族缺陷
        # （「就地容错」写成了「把异常抛出去」），只是这里连 NameError 都不需要。
        # 修法：每段各自独立 try —— 一段失败只丢它自己那份，其余照常产出。
        # 这与体检报告第九节的建议（"三个 extend 各自独立 try"）一致。
        for _label, _fn in (
            ("hardening", lambda: self._hardening_findings(path, artifact_url)),
            ("go_buildinfo", lambda: self._parse_go_buildinfo(data, artifact_url)),
            ("yara", lambda: self._parse_yara(data, artifact_url, kwargs.get("yara_rules_dir"))),
        ):
            try:
                findings.extend(_fn() or [])
            except Exception as exc:  # noqa: BLE001 - T15: 单段解析失败不得清零其余产出
                logger.warning(
                    "re_static: %s 解析失败（其余解析结果保留）%s: %s",
                    _label, type(exc).__name__, exc,
                )
        
        if not findings:
            findings.append(self._finding(artifact_url, "re_artifact_metadata", path.suffix.lower() or "artifact", f"sha256={digest}; bytes={len(data)}"))
        return findings
