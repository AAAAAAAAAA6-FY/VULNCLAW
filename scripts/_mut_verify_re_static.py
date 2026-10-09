"""`re_static` 引擎的变异验证。

为什么重写：初版 5 个变异里有 4 个锚点在目标文件里根本不存在，脚本只打印
`INVALID (anchor missing)` 然后继续；唯一执行的那个报 `KILLED`，但当时守卫
本来就是红的 —— **基线不绿时，任何变异都会"被杀死"**，这是假 KILL。

本版加了三条硬约束：
1. **前置条件**：跑变异前先确认守卫基线是绿的，否则直接中止（不做无意义的变异）。
2. **INVALID 与 KILLED 分开**：语法/导入/收集错误算 INVALID，不算 KILLED。
3. **还原必须自证**：逐字节 sha256 比对；还原失败就整体非零退出。

所有「反斜杠」都靠 `chr(92)` 拼出来，脚本自身不写任何 `\\x` 转义
（本脚本要复现的正是那个转义 bug，用字面转义写它等于自带同一个坑）。

2026-10-09 扩充：目标从"只有引擎"变成"引擎 + 守卫"两个文件，因为接入
LIEF（Mach-O / 加固检查）与 YARA-X 后，新增的守护面里**有一部分在守卫自身**
—— 例如 `_require()` 把 `pytest.fail` 退化成 `pytest.skip` 只需要改一个词，
引擎侧任何变异都碰不到它。故 MUTATIONS 改为四元组 `(名字, 目标文件, 旧串, 新串)`。
"""

from __future__ import annotations

import hashlib
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).parents[1]
TARGET = ROOT / "src" / "vulnclaw" / "engines" / "re_static_engine.py"
GUARD = ROOT / "tests" / "test_re_static_guard.py"

BS = chr(92)  # 单个反斜杠字符
DOUBLE_BS = BS + BS  # 源码里的双反斜杠（Python 里等于一个字面反斜杠）

# (名字, 目标文件, 旧串, 新串)
MUTATIONS: list[tuple[str, pathlib.Path, str, str]] = [
    # 1. 就是本次的真实缺陷：把 ELF 魔数改回字面反斜杠形式
    (
        "M1 ELF magic back to literal-backslash form",
        TARGET,
        'MAGIC_ELF = bytes.fromhex("7f454c46")',
        f'MAGIC_ELF = b"{DOUBLE_BS}x7fELF"',
    ),
    # 2. 同一个坑，DEX 魔数
    (
        "M2 DEX magic back to literal-backslash form",
        TARGET,
        'MAGIC_DEX = bytes.fromhex("6465780a")',
        f'MAGIC_DEX = b"dex{DOUBLE_BS}n"',
    ),
    # 3. PE 节名 NUL 剥离失效（同一族的第三处）
    (
        "M3 PE section-name NUL strip broken",
        TARGET,
        "s.Name.rstrip(bytes(1))",
        f's.Name.rstrip(b"{DOUBLE_BS}x00")',
    ),
    # 4. 直接断掉 ELF 分发
    ("M4 disable ELF dispatch", TARGET, "elif data.startswith(MAGIC_ELF):", "elif False:"),
    # 5. 直接断掉 DEX 分发
    ("M5 disable DEX dispatch", TARGET, "elif data.startswith(MAGIC_DEX):", "elif False:"),
    # 6. 拿掉"无产物"的可见信号
    (
        "M6 remove no-artifact warning",
        TARGET,
        'logger.warning("re_static: no artifact supplied; static analysis not performed")',
        "pass",
    ),
    # 7. 样本身份退化成不含 digest
    (
        "M7 identity loses sample digest",
        TARGET,
        'artifact_url = f"artifact://sha256/{digest}/{path.name}"',
        'artifact_url = f"artifact://sample/{path.name}"',
    ),
    # 8. APK 标记门失效（普通 zip 又会被冒充成 APK）
    ("M8 APK marker gate disabled", TARGET, "if not markers:", "if False:"),
    # 9. 拿掉"无法识别也要有声明式产出"的兜底
    ("M9 remove declaration-only fallback finding", TARGET, "if not findings:", "if False:"),
    # ---- 2026-10-09 新增：LIEF（Mach-O + 加固检查）通路 ----
    # 10. 断掉 Mach-O 分发 —— 接入前所有 Apple 二进制都静静落进兜底
    (
        "M10 disable Mach-O dispatch",
        TARGET,
        "elif data.startswith(MAGIC_MACHO) or data.startswith(MAGIC_MACHO_FAT):",
        "elif False:",
    ),
    # 11. 拿掉 FAT_MAGIC(cafebabe) 与 Java class 的第二道确认
    (
        "M11 drop LIEF format second check",
        TARGET,
        '        if self._lief_format_name(binary) != "MACHO":',
        "        if False:",
    ),
    # 12. 加固检查恒不报（缺 ASLR/DEP 静默消失）
    (
        "M12 hardening check never reports",
        TARGET,
        'missing = [name for name, ok in (("ASLR/PIE", is_pie), ("DEP/NX", has_nx)) if not ok]',
        "missing = []",
    ),
    # 13. Mach-O 魔数在但 LIEF 解不出时静默返回
    (
        "M13 Mach-O parse failure goes silent",
        TARGET,
        'logger.warning("re_static: Mach-O magic present but LIEF could not parse %s", path)',
        "pass",
    ),
    # ---- 2026-10-09 新增：YARA-X 签名通路 ----
    # 14. 规则目录为空时静默（"能力关闭"不再可见）
    (
        "M14 YARA absent rules dir goes silent",
        TARGET,
        'logger.info("re_static: no YARA rule files under %s; signature matching skipped", directory)',
        "pass",
    ),
    # 15. 坏规则被拒时静默（正是本仓库反复打击的"静默失败"）
    (
        "M15 YARA rejected rule file goes silent",
        TARGET,
        'logger.warning("re_static: YARA rule file rejected %s: %s", rule_file, exc)',
        "pass",
    ),
    # 16. scan(..., yara_rules_dir=...) 形同虚设
    (
        "M16 YARA rules-dir override ignored",
        TARGET,
        "directory = self._resolve_rules_dir(rules_dir)",
        "directory = self._resolve_rules_dir(None)",
    ),
    # ---- 2026-10-09 新增：守卫自身 ----
    # 17. fail 退化成 skip —— 依赖缺失被伪装成"通过"（PyJWT 事故的形态）
    #     锚点带前导换行是**刻意的**：本文件另有一处 `pytest.fail(`（12 空格缩进），
    #     只用 `        pytest.fail(` 会因为"12 空格里包含 8 空格"而命中错的地方。
    #     绝不能写成 `\n        pytest.fail(\n` —— 本文件是 CRLF，`\n` 后面跟的是 `\r`。
    (
        "M17 _require fails->skips",
        GUARD,
        "\n        pytest.fail(",
        "\n        pytest.skip(",
    ),
]


def _run_guard() -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, "-m", "pytest", str(GUARD), "-q", "--no-header", "-p", "no:randomly"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )


def _classify(proc: subprocess.CompletedProcess, mutated_source: str, target: pathlib.Path) -> str:
    """判定一次变异的结果。

    这里刻意不做关键字子串匹配：pytest 的失败输出会回显被测源码与 docstring，
    只要守卫的 docstring 里出现过 "ImportError" 字样，子串匹配就会把真 KILL
    误判成 INVALID（本脚本第一版就这么错过）。改用两个结构化判据：
    ① `compile()` 判语法 —— 语法坏了才是结构无效；
    ② pytest 自己的汇总行最后一个词 —— "error" 才算结构无效，"failed" 是正常失败。
    """
    try:
        compile(mutated_source, str(target), "exec")
    except SyntaxError:
        return "INVALID"
    if proc.returncode == 0:
        return "SURVIVED"
    lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
    summary = lines[-1].lower() if lines else ""
    return "INVALID" if "error" in summary else "KILLED"


def _first_failure(proc: subprocess.CompletedProcess) -> str:
    for line in (proc.stdout or "").splitlines():
        stripped = line.strip()
        if stripped.startswith("FAILED") or stripped.startswith("E "):
            return stripped[:200]
    return "(no failure line)"


def main() -> int:
    # 每个目标文件各自的原始字节与基线 sha256（新增：目标不止一个）
    targets = sorted({path for _, path, _, _ in MUTATIONS})
    originals = {path: path.read_bytes() for path in targets}
    baseline_hashes = {path: hashlib.sha256(raw).hexdigest() for path, raw in originals.items()}

    print("=== precondition: guard baseline must be GREEN ===")
    base = _run_guard()
    if base.returncode != 0:
        print("BASELINE IS RED -- mutations would be meaningless. Aborting.")
        print((base.stdout or "")[-2000:])
        return 3
    for path, digest in baseline_hashes.items():
        print(f"baseline green; {path.relative_to(ROOT)} sha256={digest[:16]}...")

    verdicts: dict[str, str] = {}
    for name, target, old, new in MUTATIONS:
        original = originals[target]
        baseline_hash = baseline_hashes[target]
        text = original.decode("utf-8")
        # 锚点必须**恰好出现一次**。`replace(..., 1)` 只替换第一处，若锚点同时命中
        # 别的位置，变异就打在错误的地方，而结果看起来仍然"KILLED"（假 KILL）。
        # 本脚本初版正是"4 个锚点根本不存在"+"1 个假 KILL"，故此处显式设闸。
        occurrences = text.count(old)
        if occurrences != 1:
            verdicts[name] = "INVALID"
            print(f"{name}: INVALID (anchor count={occurrences}, expected 1)")
            continue
        # 必须用 write_bytes：Windows 上 text 模式会把 \n 翻译成 \r\n，
        # 而目标文件本来就是 CRLF，结果是 \r\r\n，源码被写坏（本脚本初版就踩了）。
        mutated_source = text.replace(old, new, 1)
        target.write_bytes(mutated_source.encode("utf-8"))
        try:
            proc = _run_guard()
            verdict = _classify(proc, mutated_source, target)
            detail = _first_failure(proc)
        finally:
            target.write_bytes(original)
        restored = hashlib.sha256(target.read_bytes()).hexdigest() == baseline_hash
        verdicts[name] = verdict
        print(f"{name}: {verdict}; restored={restored}; {detail}")
        if not restored:
            print(f"FATAL: {target.relative_to(ROOT)} was NOT restored byte-for-byte. Aborting.")
            return 4

    killed = sum(1 for v in verdicts.values() if v == "KILLED")
    survived = [k for k, v in verdicts.items() if v == "SURVIVED"]
    invalid = [k for k, v in verdicts.items() if v == "INVALID"]
    print()
    print(f"KILLED={killed}/{len(MUTATIONS)}  SURVIVED={survived}  INVALID={invalid}")
    all_restored = all(
        hashlib.sha256(path.read_bytes()).hexdigest() == baseline_hashes[path] for path in targets
    )
    print(f"restored byte-for-byte: {all_restored}")
    return 0 if not survived and not invalid else 1


if __name__ == "__main__":
    sys.exit(main())
