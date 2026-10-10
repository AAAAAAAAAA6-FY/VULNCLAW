"""指令级反汇编通路的守卫测试（Capstone 层）。

## 这个文件为什么存在

`src/vulnclaw/engines/re_static_engine.py` 原本只有元数据 / YARA / 加固三条通路，
**完全没有指令级分析**，而 `capstone` 就装在环境里、全仓零引用。本次补上这一层。

实现初稿由 `gemini-3.1-pro` 产出，对抗复核由 `gemini-3.8-flash` 产出。
**两份产出都验过、都发现过不成立的结论**，所以这个文件里的每一条断言都是
对着**实测**写的，不是对着设计说明写的。踩过的坑逐条记在用例的 docstring 里。

## 本仓库的头号缺陷族：**"声明支持但从未接线"**

所以这里有一整组**接线测试**：`_parse_pe` / `_parse_elf` / `_parse_macho` 里
那一行"接入反汇编"的调用，**任意删掉一行都必须有测试变红**。
初稿的测试套件做不到这一点（删掉 ELF/Mach-O 的接线，全部用例照绿）。
"""

from __future__ import annotations

import ast
import struct
import sys
import textwrap
from pathlib import Path
from typing import Any, Dict, List

import pytest

from vulnclaw.engines.re_static_engine import (
    _CRYPTO_CONSTANTS,
    _DISASM_RULES,
    _HEX_IMMEDIATE,
    MAX_DISASM_SECTIONS,
    MAX_HITS_PER_RULE,
    MAX_INSTR_PER_SECTION,
    REStaticEngine,
)

pytest.importorskip("capstone", reason="指令级通路依赖 capstone；缺失时本文件整体跳过")


@pytest.fixture()
def engine() -> REStaticEngine:
    return REStaticEngine()


# =====================================================================
# 一、规则表与常量表：静态事实，不需要跑反汇编
# =====================================================================


def test_rule_table_covers_arm_not_only_x86():
    """规则表必须同时覆盖 x86 与 ARM/AArch64。

    初稿的 7 条规则**全是 x86 助记符**（cpuid/rdtsc/int3/hlt/in/out/wrmsr），
    而 `_get_cs_arch_mode` 声明支持 ARM 与 AArch64 —— 那两类架构上这些助记符
    **根本不存在**，命中率恒为 0，等于"声明支持跨架构、实际只覆盖 x86"。
    """
    for mnemonic in ("bkpt", "brk", "udf"):
        assert mnemonic in _DISASM_RULES, (
            f"ARM/AArch64 的 {mnemonic!r} 不在规则表里 —— ARM 通路的命中率会是 0"
        )
    for mnemonic in ("cpuid", "int3"):
        assert mnemonic in _DISASM_RULES


def test_low_precision_arm_mnemonics_are_deliberately_excluded():
    """刻意**不收** mrs/msr/svc —— 它们在正常 ARM 代码里极其常见。

    `svc #0` 就是普通系统调用、`mrs x0, tpidr_el0` 在正常代码里遍地都是。
    收进来只会制造噪声，而**噪声就是假证据**。这条用例把"为什么不收"锁住，
    防止以后有人"顺手补全"。
    """
    for mnemonic in ("mrs", "msr", "svc"):
        assert mnemonic not in _DISASM_RULES, (
            f"{mnemonic!r} 在正常 ARM 代码里太常见，收进规则表只会制造假阳性"
        )


def test_fake_aes_constant_is_gone():
    """`0x63636363` 曾被标成 "AES S-box characteristic" —— 那是**伪造的证据**。

    AES 的 S-box 是一张 256 字节置换表（首字节 0x63，后接 0x7c,0x77,0x7b…）。
    `0x63636363` 只是四个连续的 0x63，在 ASCII 里就是 "cccc"，在内存填充、
    字符串常量和普通局部变量初始化里随处可见。把 "cccc" 定性成"AES 特征"
    会在报告里输出毫无事实依据的命中。
    """
    assert 0x63636363 not in _CRYPTO_CONSTANTS, (
        "伪造的 AES 常量又回来了 —— 它会产出没有事实依据的 Crypto 命中"
    )
    for desc in (v[1] for v in _CRYPTO_CONSTANTS.values()):
        assert "AES" not in desc, f"不得再出现未经验证的 AES 断言：{desc!r}"


def test_crypto_constants_are_integers_with_true_values_only():
    """常量键必须是**整数**，且表里**只收真值一种印法**。

    ⚠️ 2026-10-10 实测更正（原测试把假机制写成了事实）：
    Capstone 对 imm32 立即数一律印**无符号正数十六进制**（`B8 FF FF FF FF` →
    `mov eax, 0xffffffff`，不是 `mov eax, -1`）；负号印法只出现在符号扩展的
    **imm8**（`83 /0 ib`，−128…127），**装不下 32 位常量**。
    ⇒ 原来的 `0x61C88647` / `0x12477CE0` 两条"负印法"键**不可达**，
      而且会让含正数 `0x61c88647` 的样本被误报 ⇒ 已删除，**不许加回来**。
    """
    assert all(isinstance(k, int) for k in _CRYPTO_CONSTANTS), "键必须是 int，不能是字符串"
    assert 0x9E3779B9 in _CRYPTO_CONSTANTS, "真 delta（正数印法）必须保留"
    assert 0xEDB88320 in _CRYPTO_CONSTANTS, "CRC32 多项式（正数印法）必须保留"
    # 负印法键复活 ⇒ 假阳性回来（两条都要钉住）
    assert 0x61C88647 not in _CRYPTO_CONSTANTS, "负印法条目复活 ⇒ 假阳性回来了"
    assert 0x12477CE0 not in _CRYPTO_CONSTANTS, "负印法条目复活 ⇒ 假阳性回来了"
    # 被删掉的两个值在 32 位下等价于上面的真值 —— 说明它们确实只是"另一种印法"
    assert (0x100000000 - 0x61C88647) & 0xFFFFFFFF == 0x9E3779B9
    assert (0x100000000 - 0x12477CE0) & 0xFFFFFFFF == 0xEDB88320


def test_hex_immediate_regex_is_anchored_on_0x():
    """扒立即数只认 `0x…` 形式（可带前导负号），避免把十进制/uuid 之类当成常量。"""
    assert _HEX_IMMEDIATE.findall("eax, 0x9e3779b9") == ["0x9e3779b9"]
    assert _HEX_IMMEDIATE.findall("eax, 2654435769") == []
    assert _HEX_IMMEDIATE.findall("xmm0, 0xedb88320") == ["0xedb88320"]
    # `-?` 是纯防御（R5-1，2026-10-10）：真出现负号印法时也能归一到**真值**
    assert _HEX_IMMEDIATE.findall("eax, -0x61c88647") == ["-0x61c88647"]
    assert int("-0x61c88647", 16) & 0xFFFFFFFF == 0x9E3779B9, "负号印法必须归一到真 delta"


# =====================================================================
# 二、指令级切片：有界工作、证据真实
# =====================================================================


class _FakeInstr:
    def __init__(self, address: int, mnemonic: str, op_str: str, insn_id: int = 1):
        self.id = insn_id
        self.address = address
        self.mnemonic = mnemonic
        self.op_str = op_str


def _fake_capstone(monkeypatch, instructions, *, arch=1, mode=2):
    """装一个假的 capstone 模块，让 `_disasm_slice` 走我们给定的指令流。"""
    import types

    holder: Dict[str, Any] = {}

    class _Md:
        skipdata = False

        def disasm(self, data, va):
            for i in instructions:
                yield i

    fake = types.SimpleNamespace()
    fake.Cs = lambda a, m: holder.setdefault("md", _Md())
    fake.CS_ARCH_X86 = arch
    fake.CS_MODE_32 = mode
    fake.CS_MODE_64 = 4
    fake.CS_ARCH_ARM = 8
    fake.CS_ARCH_ARM64 = 16
    fake.CS_MODE_ARM = 1
    monkeypatch.setitem(sys.modules, "capstone", fake)
    return holder


def _sections(engine, monkeypatch, blobs):
    """把 `_extract_exec_sections` 换成给定的一串 (name, va, data)。"""
    monkeypatch.setattr(engine, "_extract_exec_sections", lambda fmt, obj: list(blobs))


def test_instruction_cap_is_exact_not_off_by_one(engine, monkeypatch):
    """截断上限必须**正好**等于 MAX_INSTR_PER_SECTION，不能多算一条。

    初稿的实现是「先 `total_instr += 1`、再比 `> MAX`」，于是第 MAX+1 条指令
    会被**计数**然后才 break ⇒ `total_analyzed` 恒比真实分析条数多 1。
    **实测**：它自己附带的 `test_instruction_limit_truncation` 断言
    `total_analyzed=50000`，而真实输出是 `total_analyzed=50001` ——
    那份测试从来没跑过（交付了从未运行过的代码）。

    这里用一个**有界但远大于上限**的指令流验证边界，且断言 `truncated=True`
    （截断了必须如实说，不能假装扫完了）。

    ⚠️ 这个假对象刻意**不是**无限生成器（初版正是 `while True: yield`）：
    真实的 `md.disasm(data, va)` 到节末尾就**自然结束**，假对象若无限就与真实语义不符
    —— 一旦上限那行被删掉（变异脚本的 M07），循环会**永不终止**，表现是
    "变异脚本挂死、进程只能被杀、`finally` 来不及还原 ⇒ 源码被留在变异态"，
    而不是干净地失败。改成 `MAX_INSTR_PER_SECTION * 3` 条之后，M07 会让
    `total_analyzed` 变成 150000，被下面第一条断言当场抓住。
    """
    n = MAX_INSTR_PER_SECTION

    def bounded(data, va):
        for i in range(n * 3):
            yield _FakeInstr(va + i, "nop", "")

    import types

    fake = types.SimpleNamespace()
    fake.Cs = lambda a, m: types.SimpleNamespace(skipdata=False, disasm=bounded)
    fake.CS_ARCH_X86 = 1
    fake.CS_MODE_32 = 2
    monkeypatch.setitem(sys.modules, "capstone", fake)
    _sections(engine, monkeypatch, [(".text", 0x1000, b"\x90" * 16)])

    findings = engine._disasm_slice("PE", object(), 0x14C, "artifact://t")
    summary = next(f for f in findings if f["type"] == "re_disasm_summary")

    assert f"total_analyzed={n};" in summary["evidence"], (
        f"截断计数必须正好是 {n}，实际证据：{summary['evidence']!r}"
    )
    assert "total_analyzed=50001" not in summary["evidence"], "差一错误复发了（多算了一条）"
    assert "truncated=True" in summary["evidence"], "截断了却没有如实标注"


def test_not_truncated_when_section_is_small(engine, monkeypatch):
    """没被截断时必须写 `truncated=False` —— 这个标志位不能恒为真。"""
    _fake_capstone(monkeypatch, [_FakeInstr(0x1000, "nop", ""), _FakeInstr(0x1001, "ret", "")])
    _sections(engine, monkeypatch, [(".text", 0x1000, b"\x90\xc3")])

    findings = engine._disasm_slice("PE", object(), 0x14C, "artifact://t")
    summary = next(f for f in findings if f["type"] == "re_disasm_summary")
    assert "truncated=False" in summary["evidence"]
    assert "total_analyzed=2;" in summary["evidence"]


def test_summary_evidence_carries_va_and_decode_failures(engine, monkeypatch):
    """概况证据必须带**虚拟地址**与解码失败计数 —— 证据没有地址就不算证据。"""
    _fake_capstone(
        monkeypatch,
        [_FakeInstr(0x401000, "cpuid", ""), _FakeInstr(0x401002, "", "", insn_id=0)],
    )
    _sections(engine, monkeypatch, [(".text", 0x401000, b"\x0f\xa2\x00")])

    findings = engine._disasm_slice("PE", object(), 0x14C, "artifact://t")
    summary = next(f for f in findings if f["type"] == "re_disasm_summary")
    assert "va=0x401000" in summary["evidence"], "证据必须带虚拟地址"
    assert "failed_decode=1" in summary["evidence"], "skipdata 伪指令必须计入解码失败"


def test_rule_hit_evidence_contains_real_addresses(engine, monkeypatch):
    """规则命中证据里每条样本都必须带 `0x<地址>:` 前缀。"""
    _fake_capstone(monkeypatch, [_FakeInstr(0x401000, "cpuid", ""), _FakeInstr(0x401002, "rdtsc", "")])
    _sections(engine, monkeypatch, [(".text", 0x401000, b"\x00" * 4)])

    findings = engine._disasm_slice("PE", object(), 0x14C, "artifact://t")
    hits = [f for f in findings if f["type"] == "re_disasm_rule_hit"]
    assert hits, "cpuid/rdtsc 必须产出规则命中"
    for f in hits:
        assert "0x" in f["evidence"], f"命中证据没有地址：{f['evidence']!r}"
        assert "samples=[" in f["evidence"]


def test_rule_hits_are_capped(engine, monkeypatch):
    """单条规则的样本数必须有上限（有界工作），不能把整节指令都塞进证据。"""
    n = MAX_HITS_PER_RULE + 25
    _fake_capstone(monkeypatch, [_FakeInstr(0x1000 + i, "cpuid", "") for i in range(n)])
    _sections(engine, monkeypatch, [(".text", 0x1000, b"\x00" * n)])

    findings = engine._disasm_slice("PE", object(), 0x14C, "artifact://t")
    hit = next(f for f in findings if f["type"] == "re_disasm_rule_hit")
    samples = hit["evidence"].split("samples=[", 1)[1].rstrip("]").split(" | ")
    assert len(samples) == MAX_HITS_PER_RULE, (
        f"样本数必须被截到 {MAX_HITS_PER_RULE}，实际 {len(samples)}"
    )
    # 命中**总数**要如实报告，不能因为截断样本就少报
    assert f"hits={n}" in hit["evidence"], "命中总数必须如实报告"


def test_section_work_is_bounded(engine, monkeypatch):
    """节数必须有上限 —— 一份畸形样本不能让我们无界地反汇编下去。"""
    blobs = [(f".s{i}", 0x1000 * i, b"\x90" * 4) for i in range(MAX_DISASM_SECTIONS + 4)]
    _fake_capstone(monkeypatch, [_FakeInstr(0x1000, "nop", "")])
    _sections(engine, monkeypatch, blobs)

    findings = engine._disasm_slice("PE", object(), 0x14C, "artifact://t")
    per_section = [
        f for f in findings
        if f["type"] == "re_disasm_summary" and f["parameter"] != "(sections)"
    ]
    assert len(per_section) == MAX_DISASM_SECTIONS, (
        f"最多只该扫 {MAX_DISASM_SECTIONS} 个节，实际 {len(per_section)}"
    )

    # R5-2（2026-10-10）：节数被截断必须**如实上报** —— 否则调用者无法区分
    # "这个样本本来就只有 5 个可执行节"和"有 9 个但我只看了 5 个"。
    trunc = next((f for f in findings if f["parameter"] == "(sections)"), None)
    assert trunc is not None, "节数被截断却没有任何标注（返回值不是可观测量）"
    assert f"sections_total={MAX_DISASM_SECTIONS + 4}" in trunc["evidence"], trunc["evidence"]
    assert f"sections_analyzed={MAX_DISASM_SECTIONS}" in trunc["evidence"], trunc["evidence"]
    assert "truncated=True" in trunc["evidence"], trunc["evidence"]
    assert "dropped=4" in trunc["evidence"], trunc["evidence"]


# =====================================================================
# 三、密码学常量：整数匹配，不是子串匹配
# =====================================================================


def test_crypto_matches_positive_rendering(engine, monkeypatch):
    """正数印法必须命中。"""
    _fake_capstone(monkeypatch, [_FakeInstr(0x1000, "mov", "eax, 0x9e3779b9")])
    _sections(engine, monkeypatch, [(".text", 0x1000, b"\x00" * 4)])

    findings = engine._disasm_slice("PE", object(), 0x14C, "artifact://t")
    assert any(f["type"] == "re_disasm_rule_hit" and "Crypto" in f["parameter"] for f in findings), (
        "正数印法的 TEA 常量没被识别"
    )


def test_crypto_matches_real_capstone_bytes(engine, monkeypatch):
    """**真实 imm32 字节**必须命中 —— 用 Capstone 真会产出的那一种印法。

    ⚠️ 这条**先断言前提本身**：被替换掉的旧用例喂的是**手写的** `-0x61c88647`，
    而 Capstone 对 `mov`+imm32 **不可能**产出那种字符串 ⇒ 那条测试证明的是
    "引擎能处理我们编出来的输入"，不对应任何真实产物（空转测试），
    也正是它把 R5-1 的假缺陷锁了一年。
    现在若 Capstone 改了印法，**这条会先红**，而不是静静失效。
    """
    import capstone

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.skipdata = True
    decoded = [
        "%s %s" % (i.mnemonic, i.op_str)
        for i in md.disasm(bytes.fromhex("b9b979379e"), 0x1000)   # mov ecx, 0x9e3779b9
    ]
    assert decoded == ["mov ecx, 0x9e3779b9"], (
        f"前提变了：Capstone 对 imm32 的印法不再是正数十六进制 —— {decoded}"
    )

    _fake_capstone(monkeypatch, [_FakeInstr(0x1000, "mov", decoded[0].split(" ", 1)[1])])
    _sections(engine, monkeypatch, [(".text", 0x1000, b"\x00" * 4)])

    findings = engine._disasm_slice("PE", object(), 0x14C, "artifact://t")
    assert any("Crypto" in f["parameter"] for f in findings), (
        f"真实字节的 TEA 常量没被识别（op_str={decoded[0].split(' ', 1)[1]!r}）"
    )


def test_positive_hex_of_negative_rendering_is_not_a_hit(engine, monkeypatch):
    """R5-1 假阳性回归守卫：`0x61c88647`（负印法的**正数字面**）不得再命中。

    字节 `47 86 C8 61` 与真 delta 的 `B9 79 37 9E` **完全不同**；
    旧表里那条 "negative rendering" 会让任何这种样本被输出成 TEA 常量（僵尸证据）。
    """
    _fake_capstone(monkeypatch, [_FakeInstr(0x1000, "mov", "eax, 0x61c88647")])
    _sections(engine, monkeypatch, [(".text", 0x1000, b"\x00" * 4)])

    findings = engine._disasm_slice("PE", object(), 0x14C, "artifact://t")
    assert not any("Crypto" in f.get("parameter", "") for f in findings), (
        "0x61c88647 不是 TEA delta（它是负印法的正数字面），不得报 Crypto 命中"
    )


@pytest.mark.parametrize("op_str,true_value", [
    ("eax, 0x9e3779b90", "0x9E3779B9"),   # TEA delta 的超串
    ("eax, 0xedb883200", "0xEDB88320"),   # CRC32 多项式的超串
])
def test_crypto_is_not_substring_matched(engine, monkeypatch, op_str, true_value):
    """**超串不得误命中** —— 这是子串匹配的误报面（也是唯一的误报理由）。

    `0x9e3779b90` 在 32 位掩码下是 `0xE3779B90`，**不是**任何常量。
    但如果实现退回 `const in op_str` 的子串匹配，`"0x9e3779b9"` 会命中这个超串 ⇒ 假阳性。

    ⚠️ 2026-10-10：样本改用**表里真实存在**的常量做超串（原来是 `0x61c886470`，
    而 `0x61c88647` 那条"负印法"条目已因假阳性被删除 ⇒ 旧样本失去区分力，
    变异 M13 会变成 SURVIVED —— 那意味着这条守卫空了）。
    """
    _fake_capstone(monkeypatch, [_FakeInstr(0x1000, "mov", op_str)])
    _sections(engine, monkeypatch, [(".text", 0x1000, b"\x00" * 4)])

    findings = engine._disasm_slice("PE", object(), 0x14C, "artifact://t")
    crypto = [f for f in findings if "Crypto" in f["parameter"]]
    assert crypto == [], (
        f"{op_str} 是 {true_value} 的超串（掩码后不是任何常量），被误判成密码学常量：{crypto}"
    )


def test_crypto_hit_parameter_names_the_constant(engine, monkeypatch):
    """命中项的 parameter 里必须写明**是哪个常量**，否则无法复核。"""
    _fake_capstone(monkeypatch, [_FakeInstr(0x1000, "mov", "eax, 0xedb88320")])
    _sections(engine, monkeypatch, [(".text", 0x1000, b"\x00" * 4)])

    findings = engine._disasm_slice("PE", object(), 0x14C, "artifact://t")
    hit = next(f for f in findings if "Crypto" in f["parameter"])
    assert "0xedb88320" in hit["parameter"], f"parameter 里没写常量值：{hit['parameter']!r}"


# =====================================================================
# 四、架构判定：判不出就**绝不猜**
# =====================================================================


def test_unknown_arch_does_not_guess(engine):
    """判不出架构必须返回 `(None, None)`，**不许猜一个**默认架构。"""
    assert engine._get_cs_arch_mode("PE", 0x9999) == (None, None)
    assert engine._get_cs_arch_mode("MACHO", 0xDEADBEEF) == (None, None)
    assert engine._get_cs_arch_mode("ELF", ("sparc", 32)) == (None, None)


def test_unknown_arch_skips_without_fabricating(engine, monkeypatch):
    """判不出架构时不得产出任何 finding（尤其不许产出 summary）。"""
    _sections(engine, monkeypatch, [(".text", 0x1000, b"\x90")])
    assert engine._disasm_slice("PE", object(), 0x9999, "artifact://t") == []


def test_macho_cpu_enum_is_normalised(engine):
    """LIEF 的 `cpu_type` 是**枚举**，实现必须先归一成 int 再比较。

    **实测（LIEF 1.0.0）**：`lief.MachO.Header.CPU_TYPE.X86 == 7` 为真
    （IntEnum 语义），所以直接比较**当前并不会失效** —— 但那是依赖枚举实现
    细节的巧合。这条用例锁住"不依赖巧合"：喂一个**只带 `.value`、
    不支持与 int 比较**的枚举形状，实现仍必须判出架构。
    """

    class _PlainEnum:
        """模拟"不支持 == int"的纯枚举。"""

        def __init__(self, value):
            self.value = value

        def __eq__(self, other):  # 故意与 int 不相等
            return isinstance(other, _PlainEnum) and other.value == self.value

        __hash__ = None

    import capstone

    engine._get_cs_arch_mode("PE", 0x14C)  # 预热 import
    # R5-3（2026-10-10）：**断言完整元组**，把 mode 也钉住。
    # 原版把 `mode` 解包出来却一次都没断言 ⇒ 若把 64 位的 cpu_type(16777223)
    # 错判成 CS_MODE_32，反汇编 64 位代码会大面积解码错位，而本测试照样全绿。
    # （同一个套件里 `test_pe_machine_type_is_int_not_enum` 是断言完整元组的，口径原本不一致。）
    for raw, want in (
        (7, (capstone.CS_ARCH_X86, capstone.CS_MODE_32)),            # CPU_TYPE_X86
        (16777223, (capstone.CS_ARCH_X86, capstone.CS_MODE_64)),     # CPU_TYPE_X86_64
        (12, (capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)),          # CPU_TYPE_ARM
        (16777228, (capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)),  # CPU_TYPE_ARM64
    ):
        assert engine._get_cs_arch_mode("MACHO", _PlainEnum(raw)) == want, (
            f"cpu_type={raw} 的 (arch, mode) 与期望不符（64 位 cpu_type 尤其不能判成 32 位模式）"
        )


def test_pe_machine_type_is_int_not_enum(engine):
    """pefile 给的是裸 int，这条确认常规路径没被归一逻辑弄坏。"""
    import capstone

    assert engine._get_cs_arch_mode("PE", 0x14C) == (capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    assert engine._get_cs_arch_mode("PE", 0x8664) == (capstone.CS_ARCH_X86, capstone.CS_MODE_64)


# =====================================================================
# 五、可执行节提取：按**标志位**，不按节名；Mach-O 标志位名不能标错
# =====================================================================


class _Sec:
    def __init__(self, name, va, content, flags=0):
        self.name = name
        self.virtual_address = va
        self.content = content
        self.flags = flags


class _MachOStub:
    def __init__(self, sections):
        self.sections = sections


def test_macho_accepts_pure_instructions_flag(engine):
    """`0x80000000` 是 `PURE_INSTRUCTIONS`（`__text` 用的就是它）。

    初稿的注释把它标成 `S_ATTR_SOME_INSTRUCTIONS`，**标错了**；
    实测 LIEF 1.0.0 的 `lief.MachO.Section.FLAGS`：
        PURE_INSTRUCTIONS = 0x80000000
        SOME_INSTRUCTIONS = 0x00000400
    """
    got = engine._extract_exec_sections("MACHO", _MachOStub([_Sec("__text", 0x1000, b"\x90", 0x80000000)]))
    assert [g[0] for g in got] == ["__text"]


def test_macho_accepts_some_instructions_flag(engine):
    """`0x400` (`SOME_INSTRUCTIONS`) 也必须收 —— 初稿只取 0x80000000 会漏掉这类节。"""
    got = engine._extract_exec_sections("MACHO", _MachOStub([_Sec("__stubs", 0x2000, b"\x90", 0x00000400)]))
    assert [g[0] for g in got] == ["__stubs"], "含 SOME_INSTRUCTIONS 标志的节被漏掉了"


def test_macho_rejects_non_executable_section(engine):
    """只置了普通标志（如 `S_REGULAR` = 0）的数据节不得被当作可执行节。"""
    got = engine._extract_exec_sections("MACHO", _MachOStub([_Sec("__cstring", 0x3000, b"hi", 0x00000000)]))
    assert got == [], "数据节被误当成可执行节"


def test_pe_uses_characteristics_not_section_name(engine):
    """PE 必须按 `Characteristics & IMAGE_SCN_MEM_EXECUTE` 判定，不看节名。

    一个叫 `.text` 但**没有执行标志**的节不该被反汇编；
    一个叫 `.weird` 但有执行标志的节**必须**被反汇编。
    """

    class _PeSec:
        def __init__(self, name, va, data, chars):
            self.Name = name
            self.VirtualAddress = va
            self._data = data
            self.Characteristics = chars

        def get_data(self):
            return self._data

    class _Opt:
        ImageBase = 0x400000

    class _Pe:
        OPTIONAL_HEADER = _Opt()
        sections = [
            _PeSec(b".text\x00", 0x1000, b"AAAA", 0x40000040),   # 读，但**不**可执行
            _PeSec(b".weird\x00", 0x2000, b"BBBB", 0x20000040),  # 可执行
        ]

    got = engine._extract_exec_sections("PE", _Pe())
    assert [g[0] for g in got] == [".weird"], f"应当只取带执行标志的节，实际 {[g[0] for g in got]}"
    assert got[0][1] == 0x402000, "虚拟地址必须是 ImageBase + VirtualAddress"


# =====================================================================
# 六、故障隔离：**新能力绝不允许把老能力拉下水**
# =====================================================================


def test_safe_disasm_returns_findings_on_success(engine, monkeypatch):
    """正常路径下 `_safe_disasm` 必须原样透传 `_disasm_slice` 的结果。"""
    monkeypatch.setattr(engine, "_disasm_slice", lambda *a, **k: [{"type": "sentinel"}])
    assert engine._safe_disasm("PE", object(), 0x14C, "artifact://t") == [{"type": "sentinel"}]


def test_safe_disasm_swallows_exception(engine, monkeypatch, caplog):
    """反汇编抛异常时必须被**隔离**，返回空列表，并且**留下警告**。

    这是本次最重要的回归防线：`_disasm_slice` 是在 `_parse_pe`/`_parse_elf`/
    `_parse_macho` **各自的 try 块内部**被调用的，它内部只对 capstone 初始化做了
    try/except、**主循环没有**。异常一旦冒泡，父解析器直接 `return []`，
    连已经算好的元数据 finding 一起丢掉 —— 新能力把老能力拉下水。
    """
    def boom(*a, **k):
        raise RuntimeError("decoder exploded")

    monkeypatch.setattr(engine, "_disasm_slice", boom)
    assert engine._safe_disasm("PE", object(), 0x14C, "artifact://t") == []
    assert any("metadata unaffected" in r.message for r in caplog.records), (
        "隔离发生时必须留下可见的警告 —— 静默降级比失败更坏"
    )


def test_pe_metadata_survives_disasm_failure(engine, monkeypatch):
    """**端到端的回归证明**：反汇编炸了，PE 元数据 finding 仍然必须在。

    这条用例如果把 `_safe_disasm` 换回直接调 `_disasm_slice`，**必须变红**
    —— 那正是我们要防的回归。
    """
    monkeypatch.setattr(engine, "_disasm_slice", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    # 让 pefile 解析成功（这条用例只关心"元数据是否活下来"，PE 内容用假对象）
    import types

    fake_pe = types.SimpleNamespace(
        FILE_HEADER=types.SimpleNamespace(Machine=0x14C),
        sections=[types.SimpleNamespace(Name=b".text\x00")],
    )
    fake_mod = types.SimpleNamespace(PE=lambda data, fast_load=True: fake_pe)
    monkeypatch.setitem(sys.modules, "pefile", fake_mod)

    findings = engine._parse_pe(b"\x4d\x5a" + b"\x00" * 0x100, "artifact://t")
    kinds = [f["type"] for f in findings]
    assert "re_pe_metadata" in kinds, (
        f"反汇编失败把 PE 元数据一起弄丢了（findings={kinds}）—— 故障隔离没生效"
    )


def test_elf_metadata_survives_disasm_failure(engine, monkeypatch):
    """同上，ELF 侧也要有这层隔离。"""
    import io
    import types

    class _ElfStub:
        elfclass = 64

        def iter_sections(self):
            return [types.SimpleNamespace(name=".text")]

        def get_machine_arch(self):
            return "x64"

    fake_elffile = types.SimpleNamespace(ELFFile=lambda stream: _ElfStub())
    monkeypatch.setitem(sys.modules, "elftools.elf.elffile", fake_elffile)
    monkeypatch.setattr(engine, "_disasm_slice", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))

    findings = engine._parse_elf(b"\x7fELF" + b"\x00" * 0x40, "artifact://t")
    assert "re_elf_metadata" in [f["type"] for f in findings], "反汇编失败把 ELF 元数据一起弄丢了"


# =====================================================================
# 七、**接线测试**：删掉任何一行"接入反汇编"都必须变红
# =====================================================================


def _call_lines(method_name: str) -> List[str]:
    """从**源码**里取出某个解析方法中所有 `self._safe_disasm(...)` / `_disasm_slice(...)` 调用的文本。

    刻意用 AST 读**真实源码**而不是手抄期望值 —— 手抄会与实现漂移，
    产生"测试写着接线了、实现其实删了"的假绿。
    """
    src = Path("src/vulnclaw/engines/re_static_engine.py").read_bytes().decode("utf-8")
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == method_name:
            body = ast.get_source_segment(src, node) or ""
            return [
                ln.strip()
                for ln in textwrap.dedent(body).splitlines()
                if "_safe_disasm(" in ln or "_disasm_slice(" in ln
            ]
    raise AssertionError(f"源码里找不到方法 {method_name}")


@pytest.mark.parametrize(
    "method,fmt",
    [("_parse_pe", "PE"), ("_parse_elf", "ELF"), ("_parse_macho", "MACHO")],
)
def test_parser_is_actually_wired_to_disasm(method, fmt):
    """三个解析器**每一个**都必须真的调用反汇编，且走**隔离包装**。

    初稿的测试套件对这一点完全失明：把 `_parse_elf` / `_parse_macho` 里的接线
    整行删掉，**全部用例照绿**。这里从源码层面把它锁死。
    """
    lines = _call_lines(method)
    assert lines, f"{method} 里没有找到任何反汇编调用 —— 接线被删了"
    assert any(f'_safe_disasm("{fmt}"' in ln for ln in lines), (
        f"{method} 必须以 _safe_disasm(\"{fmt}\", ...) 接入（隔离包装），实际：{lines}"
    )
    assert not any(ln.startswith("findings.extend(self._disasm_slice(") for ln in lines), (
        f"{method} 绕过了隔离包装直接调 _disasm_slice：{lines}"
    )


def test_disasm_slice_is_only_called_through_safe_wrapper(engine):
    """`_disasm_slice` 在源码里只应被**定义**，不应被解析器直接调用。

    直接调用次数必须为 0 —— 所有调用点都要经过 `_safe_disasm`。
    """
    src = Path("src/vulnclaw/engines/re_static_engine.py").read_bytes().decode("utf-8")
    tree = ast.parse(src)
    call_sites = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute) and node.attr == "_disasm_slice"
        and isinstance(node.ctx, ast.Load)
    ]
    assert len(call_sites) == 1, (
        f"`_disasm_slice` 应只在 `_safe_disasm` 内部被调用一次，实际 {len(call_sites)} 处（行 {call_sites}）"
    )
    # 那一处必须落在 _safe_disasm 的函数体里
    safe_node = next(
        (n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_safe_disasm"),
        None,
    )
    assert safe_node is not None, "`_safe_disasm` 不见了 —— 隔离包装被删了"
    assert safe_node.lineno <= call_sites[0] <= (safe_node.end_lineno or safe_node.lineno), (
        f"`_disasm_slice` 的调用（行 {call_sites[0]}）不在 `_safe_disasm`（行 "
        f"{safe_node.lineno}-{safe_node.end_lineno}）体内 —— 有人绕过了隔离包装"
    )


def test_capstone_missing_is_visible_not_silent(engine, monkeypatch, caplog):
    """capstone 缺失时必须**留下警告**再返回空 —— 不许静默降级。

    用 `sys.modules["capstone"] = None` 让 `import capstone` 抛 ImportError。
    """
    monkeypatch.setitem(sys.modules, "capstone", None)
    _sections(engine, monkeypatch, [(".text", 0x1000, b"\x90")])

    assert engine._disasm_slice("PE", object(), 0x14C, "artifact://t") == []
    assert any("capstone" in r.message for r in caplog.records), (
        "capstone 缺失却没有任何可见警告 —— 这是静默降级"
    )


# =====================================================================
# 八、端到端：**真实** PE 样本走完整个 scan，不打 mock
# =====================================================================


def _minimal_pe(code: bytes) -> bytes:
    """手工构造一个**真的能被 pefile 解析**的最小 PE32。

    刻意不 mock `pefile` —— 初稿的"端到端"用例把 `pefile` 整个换成 MagicMock，
    于是 `s.Characteristics`、`s.Name.rstrip()`、`fast_load=True` 之后的节表可读性
    **全都由 mock 凭空编造**，`pefile` 的真实行为一个都没测到。
    这里给真实字节，测真实的解析链路。
    """
    sect_align, file_align = 0x1000, 0x200
    headers_size = 0x200
    raw = code.ljust(file_align, b"\x00")

    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 64)

    coff = struct.pack("<HHIIIHH", 0x014C, 1, 0, 0, 0, 0xE0, 0x0102)

    opt = bytearray(0xE0)
    struct.pack_into("<H", opt, 0x00, 0x10B)          # PE32
    struct.pack_into("<I", opt, 0x10, 0x1000)         # AddressOfEntryPoint
    struct.pack_into("<I", opt, 0x14, 0x1000)         # BaseOfCode
    struct.pack_into("<I", opt, 0x1C, 0x400000)       # ImageBase
    struct.pack_into("<I", opt, 0x20, sect_align)     # SectionAlignment
    struct.pack_into("<I", opt, 0x24, file_align)     # FileAlignment
    struct.pack_into("<H", opt, 0x44, 4)              # MajorSubsystemVersion
    struct.pack_into("<I", opt, 0x38, headers_size)   # SizeOfHeaders
    struct.pack_into("<H", opt, 0x5C, 2)              # Subsystem = GUI
    struct.pack_into("<I", opt, 0x5C + 0x24, 0)       # NumberOfRvaAndSizes

    sec = bytearray(40)
    sec[0:8] = b".text\x00\x00\x00"
    struct.pack_into("<I", sec, 0x08, len(code))       # VirtualSize
    struct.pack_into("<I", sec, 0x0C, 0x1000)          # VirtualAddress
    struct.pack_into("<I", sec, 0x10, len(raw))        # SizeOfRawData
    struct.pack_into("<I", sec, 0x14, headers_size)    # PointerToRawData
    struct.pack_into("<I", sec, 0x24, 0x60000020)      # CODE|EXECUTE|READ

    blob = bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + bytes(sec)
    return blob.ljust(headers_size, b"\x00") + raw


@pytest.mark.asyncio
async def test_scan_real_pe_yields_disasm_findings(tmp_path):
    """**真实 PE + 真实 pefile + 真实 capstone**，走完整 `scan()`。

    `.text` 里放 `0F A2`（cpuid）与 `CC`（int3），两条都必须在规则表里命中。
    这条用例不打任何 mock —— 如果 `pefile` 的字段名写错、或节表读不出来、
    或架构判定失败，它会直接红。
    """
    artifact = tmp_path / "sample.exe"
    artifact.write_bytes(_minimal_pe(b"\x0f\xa2\xcc"))

    findings = await REStaticEngine().scan(str(artifact), None)

    kinds = [f["type"] for f in findings]
    assert "re_pe_metadata" in kinds, f"真实 PE 没解析出元数据：{kinds}"
    assert "re_disasm_summary" in kinds, f"真实 PE 没产出反汇编概况：{kinds}"
    hits = [f for f in findings if f["type"] == "re_disasm_rule_hit"]
    assert hits, f"cpuid/int3 在真实 PE 里没有命中任何规则：{kinds}"
    names = " ".join(f["parameter"] for f in findings)
    assert "cpuid" in names, f"没识别出 cpuid：{names}"
    assert "int3" in names, f"没识别出 int3：{names}"


@pytest.mark.asyncio
async def test_scan_real_pe_evidence_carries_addresses(tmp_path):
    """真实样本的每条反汇编证据都必须带**真实虚拟地址**（0x401000 = 0x400000+0x1000）。"""
    artifact = tmp_path / "sample.exe"
    artifact.write_bytes(_minimal_pe(b"\x0f\xa2"))

    findings = await REStaticEngine().scan(str(artifact), None)
    hit = next(f for f in findings if f["type"] == "re_disasm_rule_hit")
    assert "0x401000" in hit["evidence"], (
        f"证据里的地址不是 0x401000（ImageBase 0x400000 + RVA 0x1000）：{hit['evidence']!r}"
    )


@pytest.mark.asyncio
async def test_scan_real_pe_without_capstone_still_returns_metadata(tmp_path, monkeypatch):
    """真实 PE 但 capstone 不可用 ⇒ **元数据必须照常产出**，只是少了反汇编层。

    这条同时是"隔离包装"在**真实样本**上的端到端证明。
    """
    artifact = tmp_path / "sample.exe"
    artifact.write_bytes(_minimal_pe(b"\x0f\xa2"))
    monkeypatch.setitem(sys.modules, "capstone", None)

    findings = await REStaticEngine().scan(str(artifact), None)
    kinds = [f["type"] for f in findings]
    assert "re_pe_metadata" in kinds, f"capstone 缺失把元数据也弄丢了：{kinds}"
    assert "re_disasm_summary" not in kinds, "capstone 缺失却产出了反汇编结果（编造）"


@pytest.mark.asyncio
async def test_skipdata_makes_disasm_continue_past_undecodable_bytes(tmp_path):
    """`md.skipdata = True` 必须让线性反汇编**越过坏字节继续**，并如实计入解码失败。

    为什么单独一条（变异脚本 M17 的由来）：`md.skipdata = True` 这个赋值长期
    **没有任何观测点** —— 本文件绝大多数用例用 `_fake_capstone` 把 capstone 整体换掉
    （假 `disasm` 返回固定列表，`skipdata` 赋给谁都**没人读**）；唯一不打 mock 的那几条
    用的真实 PE 其 `.text` **全是可解码指令** ⇒ 开关两边 `failed_decode` 都是 0。
    实测：把 M17（`True` → `False`）打上去，全套 35 条用例**照绿**（SURVIVED）。

    造样本时踩过两个坑，写在这里免得重犯：

    ① **短样本里测出来的"坏字节"不可信**。最初选的是 `C7 F8`（以为是无效 ModRM），
       在 3 字节小样本里它确实报错；但补足 6 字节后它是**合法的** `xbegin rel32`
       ⇒ 在真实 512 字节的节里一条坏字节都没有，`failed_decode` 依然是 0。
       **教训：判"这段字节解不开"必须在真实长度下测，不能用玩具样本。**
    ② 节数据不能只给几个字节让 `_minimal_pe` 补零 —— 尾部几百个 `0x00` 会解码成
       `add byte ptr [eax], al`，把结论淹掉。这里给**正好 512 字节**的完整数据。

    实测（capstone 5.0.7，X86/32）：`0F A2` + `FF`×8 + `CC`×8 + `90`×494
      `skipdata=True`  ⇒ total=510、7 个 `.byte`、**7 条 int3 命中**
      `skipdata=False` ⇒ total=1（只剩 cpuid）、0 个 `.byte`、**0 条 int3**

    坏字节后面放 **8 枚** `CC` 而不是一枚：后续重新对齐时可能吞掉一枚，
    留足余量才不会出现"偶然性假红/假绿"。

    ⇒ 两处断言缺一不可：只看 `failed_decode` 会漏掉"停下但计数照旧"，
      只看 int3 会漏掉"跳过了却没计入失败"。
    """
    code = b"\x0f\xa2" + b"\xff" * 8 + b"\xcc" * 8 + b"\x90" * (512 - 18)
    artifact = tmp_path / "badbytes.exe"
    artifact.write_bytes(_minimal_pe(code))

    findings = await REStaticEngine().scan(str(artifact), None)

    evidence = next(f for f in findings if f["type"] == "re_disasm_summary")["evidence"]
    failed_decode = int(evidence.split("failed_decode=")[1].split(";")[0])
    assert failed_decode >= 1, (
        f"坏字节没被计入解码失败（skipdata 关掉时这个计数恒为 0）：{evidence!r}"
    )

    names = " ".join(f["parameter"] for f in findings)
    assert "int3" in names, (
        f"坏字节**之后**的 int3 没被解码 —— 反汇编在坏字节处停住了（skipdata 失效）：{names!r}"
    )
