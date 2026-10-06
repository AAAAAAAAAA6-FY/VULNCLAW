#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)

"""对 P0 修复做变异验证（2026-10-06 SAST gitignore 静默失能）。

纪律：**没差异 ≠ 没问题**。每个变异必须让对应守卫变红（KILLED），
否则说明该守卫是"假绿"，必须修到能抓为止。

变异清单
--------
M1 去掉 --no-git-ignore   ⇒ 主用例检出守卫必须红（P0 回归）
M2 恢复「✅ 0 个发现」   ⇒ 日志口径守卫必须红（✅ 型静默失能回归）
M3 篡改落点到非 ignore 目录 ⇒ 前置条件守卫必须红（守卫自身失效检测）
M4 _normalize 丢字段      ⇒ 字段完整性守卫必须红

每个变异后：ast.parse 校验 + 读回区段确认改动真的落地。
"""
from __future__ import annotations

import ast
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ADAPTER = ROOT / "src" / "vulnclaw" / "code" / "engines" / "semgrep_adapter.py"
REPO_MGR = ROOT / "src" / "vulnclaw" / "code" / "repo_manager.py"
#: 备份放系统 TEMP —— 放源码目录会在 git status 里留下痕迹，
#: 且.with_suffix(".py.mutbak") 这类写法会把 .py 整段替换掉。
_TMP = Path(os.environ.get("TEMP", "/tmp"))
BACKUP_FILES = {
    ADAPTER: _TMP / "sast_mut_semgrep_adapter.py",
    REPO_MGR: _TMP / "sast_mut_repo_manager.py",
}
TEST_FILE = "tests/test_sast_clone_workspace_scan.py"

VENV_PY = ROOT / "venv" / "Scripts" / "python.exe"
if not VENV_PY.exists():
    VENV_PY = sys.executable

#: 本机 semgrep 装在系统 Python（venv 里没有）—— 见报告 §2.2 镜像型缺陷
SEMGREP_DIR = r"C:\Users\39624\AppData\Local\Python\pythoncore-3.14-64\Scripts"
ENV_WITH_SEMGREP = dict(os.environ)
if SEMGREP_DIR and Path(SEMGREP_DIR).exists():
    ENV_WITH_SEMGREP["PATH"] = SEMGREP_DIR + os.pathsep + os.environ.get("PATH", "")

MUTATIONS = [
    (
        "M1_remove_no_git_ignore",
        "去掉 --no-git-ignore（P0 缺陷本身）",
        "        cmd = [semgrep, \"scan\", \"--json\", \"--output\", output_file,\n"
        "               \"--no-git-ignore\"]",
        "        cmd = [semgrep, \"scan\", \"--json\", \"--output\", output_file]",
        ADAPTER,
        "tests/test_sast_clone_workspace_scan.py",
    ),
    (
        "M2_restore_success_log",
        "恢复「✅ 0 个发现」（✅ 型静默失能回归）",
        "                if scanned == 0 and not findings:",
        "                if False:  # MUTATION",
        ADAPTER,
        TEST_FILE,
    ),
    (
        "M3_workspace_outside_gitignore",
        "把 clone 落点移出 gitignore 覆盖范围（守卫自身失效检测）",
        "        self.workspace = workspace or os.path.join(PROJECT_CACHE_DIR, \"code_workspace\")",
        "        self.workspace = workspace or os.path.join(\n"
        "            os.path.dirname(PROJECT_CACHE_DIR), \"code_workspace_outside\")",
        REPO_MGR,
        TEST_FILE,
    ),
    (
        "M4_normalize_drops_fields",
        "_normalize 丢字段（file 变空）",
        "                \"file\": result.get(\"path\", \"\"),",
        "                \"file\": \"\",  # MUTATION",
        ADAPTER,
        TEST_FILE,
    ),
    (
        "M5_no_file_count_in_log",
        "✅ 日志不带「已扫 N 个文件」计数（回到自相矛盾口径）",
        "                    logger.info(\n"
        "                        f\"✅ [Semgrep] 扫描完成: {len(findings)} 个发现\"\n"
        "                        f\"（已扫 {scanned} 个文件）\"\n"
        "                    )",
        "                    logger.info(\n"
        "                        f\"✅ [Semgrep] 扫描完成: {len(findings)} 个发现\"\n"
        "                    )",
        ADAPTER,
        TEST_FILE,
    ),
]


def run_tests() -> tuple[int, str]:
    proc = subprocess.run(
        [str(VENV_PY), "-m", "pytest", TEST_FILE, "-q", "-p", "no:warnings", "--tb=no"],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
        errors="replace", env=ENV_WITH_SEMGREP,
    )
    return proc.returncode, (proc.stdout or "")[-1200:]


def restore_all(backups: dict[Path, Path], originals: dict[Path, str]) -> bool:
    """还原全部被变异的文件。

    2026-10-06 实测教训（**两次**）：
    ①  只靠外层 finally ⇒ 中途 raise/continue 会让源码停在被污染状态；
    ②  只在 finally 里 `write_text(originals[...])` 仍不够 ——
        连续变异不同文件时，快照与写入交错，仍出现过
        「`# MUTATION` 注释留在源码里」且**还原自检却报绿**。
    ⇒ 这里同时做两件事：文本还原 + **字节级比对**，
       任何一项不一致就报红并以退出码 2 收场。
    """
    ok = True
    for f, _b in backups.items():
        f.write_text(originals[f], encoding="utf-8")
    for f, b in backups.items():
        same = f.read_bytes() == b.read_bytes()
        if not same:
            # 文本已还原但字节不同 ⇒ 行尾被改（CRLF/LF），
            # 用备份的原始字节覆盖回去。
            shutil.copy2(b, f)
            same = f.read_bytes() == b.read_bytes()
            print(f"  ↻ {f.relative_to(ROOT)} 行尾被改，已按备份字节还原")
        print(f"  {'✅' if same else '❌'} {f.relative_to(ROOT)}")
        if not same:
            ok = False
    return ok


def main() -> int:
    backups = BACKUP_FILES
    for f, b in backups.items():
        shutil.copy2(f, b)
    originals = {f: f.read_text(encoding="utf-8") for f in backups}

    results: list[tuple[str, str, str, str]] = []
    # ⛔ 不用 `return` 在 finally 里（SyntaxWarning：会吞掉异常）。
    restore_ok = True
    try:
        print("=" * 74)
        print("基线（未变异）")
        print("=" * 74)
        rc, out = run_tests()
        tail = out.strip().splitlines()[-1] if out.strip() else "(no output)"
        print(f"基线退出码={rc}  {tail}")
        baseline_green = rc == 0
        if not baseline_green:
            print("❌ 基线就红 ⇒ 变异无意义，先修基线")
        else:
            print("✅ 基线绿（可作为对照）")

        for name, desc, old, new, target_file, _t in MUTATIONS:
            original = originals[target_file]
            if old not in original:
                results.append((name, desc, "SKIP", "锚点未命中"))
                print(f"\n[{name}] {desc}\n  ⚠️ 锚点未命中，跳过")
                continue

            mutated = original.replace(old, new, 1)
            try:
                ast.parse(mutated)
            except SyntaxError as e:
                results.append((name, desc, "INVALID", f"语法错误:{e}"))
                print(f"\n[{name}] {desc}\n  ❌ 语法错误: {e}")
                continue
            if mutated == original:
                results.append((name, desc, "INVALID", "replace 未生效"))
                continue

            target_file.write_text(mutated, encoding="utf-8")
            try:
                landed = new.strip().splitlines()[0][:50] in target_file.read_text(encoding="utf-8")
                rc, out = run_tests()
                tail = out.strip().splitlines()[-1] if out.strip() else ""
                killed = rc != 0
                status = "KILLED ✅" if killed else "SURVIVED ❌"
                results.append((name, desc, status, tail))
                print(f"\n[{name}] {desc}")
                print(f"  落地={landed}  退出码={rc}  {status}")
                print(f"  尾部: {tail}")
                if not killed:
                    print("  ⛔ 守卫未抓住该变异 ⇒ 该守卫无效，必须修")
            finally:
                # 逐个变异后立刻还原（不依赖外层 finally）——
                # 2026-10-06 实测：只靠外层 finally 时，中途任何
                # raise/continue 都会让源码停留在被污染状态。
                target_file.write_text(originals[target_file], encoding="utf-8")
    finally:
        print("\n" + "=" * 74)
        print("还原自检")
        print("=" * 74)
        restore_ok = restore_all(backups, originals)
        for b in backups.values():
            b.unlink(missing_ok=True)
        if not restore_ok:
            print("  ⛔ 源码未完全还原！请 `git checkout --` 后重跑。")

    print("\n" + "=" * 74)
    print("变异验证汇总")
    print("=" * 74)
    if not restore_ok:
        print("  ❌ 源码未还原，结论不可信（退出码 2）")
        return 2
    killed_n = sum(1 for r in results if r[2].startswith("KILLED"))
    for name, desc, status, note in results:
        print(f"  {status:12s} {name:30s} {desc}")
    print(f"\n  KILLED {killed_n}/{len(results)}")
    if killed_n == len(results) and baseline_green:
        print("  ✅ 全部变异被抓住 ⇒ P0 修复的守卫真实有效")
        return 0
    print("  ❌ 存在未被抓住的变异 / 基线异常 ⇒ 守卫需返工")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())