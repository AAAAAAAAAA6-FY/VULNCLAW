#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)

"""对工具解析守卫做变异验证（2026-10-06 venv 可见性修复）。

变异清单
--------
M1 移除 venv 目录补查      ⇒ venv 可见性守卫必须红（P0 根因本身）
M2 解释器检查移到 PATH 之后 ⇒ python 指向守卫必须红（会命中别的环境）
M3 非 venv 不返回 None     ⇒ 误判守卫必须红（会把系统目录当项目工具）
M4 sqlmapapi 别名被移除     ⇒ 别名回归守卫必须红
M5 缺失工具改成"猜一个路径" ⇒ 假阳性守卫必须红（比不可用更危险）

还原纪律沿用 SAST 那轮踩出来的模板：
逐变异立刻还原 + 文本/字节双轮比对 + 不一致以退出码 2 收场。
"""
from __future__ import annotations

import ast
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UTILS = ROOT / "src" / "vulnclaw" / "core" / "utils.py"
PYPROJECT = ROOT / "pyproject.toml"
TEST_FILE = "tests/test_tool_path_resolution.py"

VENV_PY = ROOT / "venv" / "Scripts" / "python.exe"
if not VENV_PY.exists():
    VENV_PY = sys.executable

_TMP = Path(os.environ.get("TEMP", "/tmp"))
BACKUPS = {UTILS: _TMP / "tpmut_utils.py", PYPROJECT: _TMP / "tpmut_pyproject.toml"}

MUTATIONS = [
    (
        "M1_remove_venv_lookup",
        "移除 venv Scripts/bin 补查（P0 根因本身）",
        UTILS,
        "    # ③ 项目 venv 的 Scripts/bin（pip 装的东西都在这）\n"
        "    if scripts_dir:\n"
        "        for ext in (\".exe\", \".cmd\", \".bat\", \"\"):\n"
        "            cand = os.path.join(scripts_dir, tool_name + ext)\n"
        "            if os.path.exists(cand):\n"
        "                _TOOL_CACHE[tool_name] = cand\n"
        "                return cand",
        "    # ③ MUTATION: venv 补查被移除\n"
        "    if False:\n"
        "        pass",
    ),
    (
        "M2_interpreter_check_after_path",
        "解释器检查移到 PATH 之后（会命中别的 Python 环境）",
        UTILS,
        "    # ① 解释器类工具：强制指向项目 venv\n"
        "    if tool_name.lower() in _INTERPRETER_ALIASES and scripts_dir:",
        "    # ① MUTATION: 解释器检查被跳过\n"
        "    if False:",
    ),
    (
        "M3_nonvenv_returns_dir",
        "非 venv 环境也返回目录（会把系统目录当项目工具）",
        UTILS,
        "    if not is_venv and os.path.basename(base) not in (\"Scripts\", \"bin\"):\n"
        "        return None",
        "    if False:  # MUTATION: 不再要求 venv\n"
        "        return None",
    ),
    (
        "M5_guess_missing_tool",
        "缺失工具改成「猜一个路径」（假阳性，比不可用更危险）",
        UTILS,
        "    third = os.path.join(settings.thirdparty_dir, tool_name)",
        "    _TOOL_CACHE[tool_name] = os.path.join(scripts_dir or \"\", tool_name)\n"
        "    return _TOOL_CACHE[tool_name]  # MUTATION: 无条件猜一个路径\n"
        "    third = os.path.join(settings.thirdparty_dir, tool_name)",
    ),
]

#: **等价变异**：预期 SURVIVED，且属预期结果（见下方 EQ1 说明）。
#: 仍会实际执行并记录 —— 用它佐证「结论不是猜的」。
EQUIVALENT_MUTATIONS = [
    (
        "EQ1_sqlmap_alias_points_wrong",
        "sqlmapapi 别名指向不存在的文件（等价变异，预期 SURVIVED）",
        UTILS,
        '    _tool_aliases = {\n        "sqlmapapi": os.path.join("sqlmap", "sqlmapapi.py"),\n    }',
        '    _tool_aliases = {\n        "sqlmapapi": os.path.join("sqlmap", "EQ1_WRONG.py"),\n    }',
    ),
]

# EQ1 说明（2026-10-06 实测）
# -----------------------
# sqlmapapi 的解析有**两条等价路径**：
#   ① 别名分支：`_tool_aliases['sqlmapapi']` → `thirdparty/sqlmap/sqlmapapi.py`
#   ② 目录型分支：`thirdparty/sqlmap` 是目录 ⇒ 内部候选
#      `sqlmapapi.py` / `sqlmapapi.exe` / `sqlmapapi` 里第一个存在的
# ⇒ 把别名指向 `EQ1_WRONG.py`（不存在）时，① 落空但 ② 仍命中同一文件
# ⇒ **行为完全等价**，任何行为级断言都区分不了。
#
# 工程含义（防御深度，非缺陷）：
#   别名分支与目录型分支互为冗余保险。删掉任一条，能力都不丢。
#   只有当 `thirdparty/sqlmap` 整个目录消失时，两条才会同时失效。
# ⇒ 因此 M4 换成 EQ1 作为对照记录，M1~M3/M5 才是有效变异。


def run_tests() -> tuple[int, str]:
    proc = subprocess.run(
        [str(VENV_PY), "-m", "pytest", TEST_FILE, "-q", "-p", "no:warnings", "--tb=no"],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    return proc.returncode, (proc.stdout or "")[-1200:]


def _read(p: Path) -> str:
    """统一按 LF 读入 —— ⚠️ 必须归一化换行。

    2026-10-06 实测踩坑：源码在Windows 上是 **CRLF**，
    而变异锚点里写的是 `\n` ⇒ `old not in original` **永远为假**
    ⇒ 全部变异 SKIP，却因为基线是绿的而被误读成
    「KILLED 0/N 但基线正常」这种含糊结论。
    **SKIP 是最危险的变异结果**：它看起来像"变异无效"，
    实际是"根本没测"。
    """
    return p.read_text(encoding="utf-8").replace("\r\n", "\n")


def _write(p: Path, text: str) -> None:
    """写回时保持原有的换行风格（先看原文件是 CRLF 还是 LF）。"""
    raw = p.read_bytes()
    nl = "\r\n" if b"\r\n" in raw else "\n"
    body = text.replace("\r\n", "\n")
    p.write_bytes(body.replace("\n", nl).encode("utf-8"))


def restore_all(backups: dict[Path, Path], originals: dict[Path, str]) -> bool:
    ok = True
    for f in backups:
        _write(f, originals[f])
    for f, b in backups.items():
        if f.read_bytes() != b.read_bytes():
            shutil.copy2(b, f)
            print(f"↻ {f.relative_to(ROOT)} 行尾被改，已按备份字节还原")
        same = f.read_bytes() == b.read_bytes()
        print(f"  {'OK ' if same else 'FAIL'} {f.relative_to(ROOT)}")
        if not same:
            ok = False
    return ok


def main() -> int:
    for f, b in BACKUPS.items():
        shutil.copy2(f, b)
    originals = {f: _read(f) for f in BACKUPS}

    results: list[tuple[str, str, str]] = []
    restore_ok = True
    try:
        print("=" * 74)
        print("基线（未变异）")
        print("=" * 74)
        rc, out = run_tests()
        tail = out.strip().splitlines()[-1] if out.strip() else "(no output)"
        print(f"基线退出码={rc}  {tail}")
        baseline_green = rc == 0
        print("OK基线绿（可作为对照）" if baseline_green else "基线就红 ⇒ 变异无意义")

        for name, desc, target, old, new in MUTATIONS:
            original = originals[target]
            if old not in original:
                # ⚠️ SKIP 是最危险的结果：看起来像「变异无效」，
                # 实际是「根本没测」。Windows 源码是 CRLF 而锚点写 LF
                # ⇒ 永不命中（2026-10-06 实测踩过）。故必须显式刺眼。
                results.append((name, desc, "SKIP"))
                print(f"\n[{name}] {desc}\n  ⛔ 锚点未命中 ⇒ 变异**根本没执行**，结论无效！")
                continue
            mutated = original.replace(old, new, 1)
            try:
                if target.suffix == ".toml":
                    tomllib.loads(mutated)
                else:
                    ast.parse(mutated)
            except Exception as e:  # noqa: BLE001 - 变异体检脚本：单个变异体异常记为 INVALID，不中断整批
                results.append((name, desc, "INVALID"))
                print(f"\n[{name}] {desc}\n  语法错误: {type(e).__name__}: {e}")
                continue
            if mutated == original:
                results.append((name, desc, "INVALID"))
                print(f"\n[{name}] {desc}\n  replace 未生效")
                continue

            _write(target, mutated)
            try:
                probe = next((x for x in new.splitlines() if x.strip()), "")
                landed = bool(probe) and probe.strip()[:50] in _read(target)
                rc, out = run_tests()
                killed = rc != 0
                status = "KILLED" if killed else "SURVIVED"
                results.append((name, desc, status))
                print(f"\n[{name}] {desc}")
                print(f"  落地={landed}  退出码={rc}  {status}")
                if not killed:
                    print("  守卫未抓住该变异 ⇒ 该守卫无效，必须修")
            finally:
                _write(target, originals[target])

        # ── 等价变异对照：预期 SURVIVED，仍实跑并记录 ──
        for name, desc, target, old, new in EQUIVALENT_MUTATIONS:
            original = originals[target]
            if old not in original:
                results.append((name, desc, "EQ-SKIP"))
                print(f"\n[{name}] {desc}\n  锚点未命中")
                continue
            mutated = original.replace(old, new, 1)
            try:
                ast.parse(mutated)
            except Exception as e:  # noqa: BLE001 - 变异体检脚本：单个变异体异常记为 EQ-INVALID，不中断整批
                results.append((name, desc, "EQ-INVALID"))
                print(f"\n[{name}] {desc}\n  语法错误: {e}")
                continue
            _write(target, mutated)
            try:
                rc, out = run_tests()
                killed = rc != 0
                status = "EQ-KILLED(意外)" if killed else "EQ-SURVIVED(预期)"
                results.append((name, desc, status))
                print(f"\n[{name}] {desc}")
                print(f"  退出码={rc}  {status}")
                if not killed:
                    print("  等价变异 SURVIVED 属预期（防御冗余，非缺陷），见文件头 EQ1")
            finally:
                _write(target, originals[target])
    finally:
        print("\n" + "=" * 74)
        print("还原自检")
        print("=" * 74)
        restore_ok = restore_all(BACKUPS, originals)
        for b in BACKUPS.values():
            b.unlink(missing_ok=True)
        if not restore_ok:
            print("  源码未完全还原！请 git checkout -- 后重跑。")

    print("\n" + "=" * 74)
    print("变异验证汇总")
    print("=" * 74)
    if not restore_ok:
        print("  源码未还原，结论不可信（退出码 2）")
        return 2
    real = [r for r in results if not r[2].startswith("EQ-")]
    killed_n = sum(1 for r in real if r[2] == "KILLED")
    for name, desc, status in results:
        print(f"  {status:18s} {name:32s} {desc}")
    print()
    print(f"  有效变异 KILLED {killed_n}/{len(real)}")
    for r in results:
        if r[2].startswith("EQ-"):
            print(f"  等价变异 {r[0]}: {r[2]}")
    if killed_n == len(real) and baseline_green:
        print("  全部有效变异被抓住 => 工具解析守卫真实有效")
        print("  等价变异 SURVIVED 已记录，属预期（防御冗余，非缺陷）")
        return 0
    print("  存在未被抓住的有效变异 / 基线异常 => 守卫需返工")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())