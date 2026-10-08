# -*- coding: utf-8 -*-
"""缺陷 C+E 变异验证（M9/M10/M13/M14/M15）。

⚠️ 2026-10-09 起的新规矩（第 1 批血的教训）：
  · 每条变异的**函数体不得逐字节相同**（脚本末尾会自查并报错）
  · 变异体**语法必须仍合法**，否则记 INVALID_SYNTAX、不计入 KILLED
    （解析失败不是判定失败 —— 见第 1 批 M1/M3 的假证据事故）
  · 打印**全部** FAILED 行，不只第一个
"""
from __future__ import annotations

import ast
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
GUARD = "tests/test_defect_c_e_guard.py"
REG = ROOT / "src" / "vulnclaw" / "core" / "tool_registry.py"
BENCH = ROOT / "scripts" / "benchmark.py"
FHC = ROOT / "scripts" / "fixture_health_check.py"

MUT = [
    {"id": "M9", "file": REG, "name": "删掉 stdout_truncated 字段",
     "old": '        "stdout_truncated": out_trunc,\n',
     "new": ""},
    {"id": "M10", "file": REG, "name": "让 stdout_truncated 恒为 False（伪造『没截断』）",
     "old": "    out_trunc = len(stdout_text) > _STDOUT_LIMIT\n",
     "new": "    out_trunc = False\n"},
    {"id": "M13", "file": BENCH, "name": "把异常重新吞成 []（raise 改回 return []）",
     "old": '        logger.error(f"  [!] case {spec.get(\'id\')} 执行异常: {exc}")\n        raise\n',
     "new": '        logger.error(f"  [!] case {spec.get(\'id\')} 执行异常: {exc}")\n        return []\n'},
    {"id": "M14", "file": FHC, "name": "让运行异常算健康（bad → known）",
     "old": '                bad.append((path.stem, str(case.get("id")), why))\n',
     "new": '                known.append((path.stem, str(case.get("id")), why))\n'},
    {"id": "M15", "file": FHC, "name": "--quiet 下把错误输出也静默（redirect_stderr 一起包）",
     "old": "                    with redirect_stdout(io.StringIO()):\n",
     "new": "                    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):\n"},
]


def _run() -> tuple[int, str]:
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    p = subprocess.run([sys.executable, "-m", "pytest", GUARD, "-q", "--no-header",
                        "-p", "no:cacheprovider"], cwd=str(ROOT),
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace", env=env)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def _valid(src: str) -> bool:
    try:
        ast.parse(src)
        return True
    except SyntaxError as se:
        print(f"      [语法错误] {se.msg} @ line {se.lineno}")
        return False


def _self_check_no_duplicate_bodies() -> None:
    """自查：MUT 表里不得有两条**逐字节相同**的变异（第 1 批 M3 是 M1 副本）。"""
    seen = {}
    for m in MUT:
        key = (str(m["file"]), m["old"], m["new"])
        if key in seen:
            raise SystemExit(
                f"变异表里有重复项：{m['id']} 与 {seen[key]} 逐字节相同 ⇒ 假证据")
        seen[key] = m["id"]


def main() -> int:
    if "--list" in sys.argv:
        for m in MUT:
            print(f"  {m['id']}  {m['name']}")
        return 0

    _self_check_no_duplicate_bodies()

    code, out = _run()
    if code != 0:
        print("[FAIL] 基线不绿，无法归因：")
        print(out[-2000:])
        return 2
    print("[OK] 基线全绿\n")

    backups = {}
    for f in {m["file"] for m in MUT}:
        b = ROOT / "_runtime_cache" / "verify" / (f.stem + ".cbak")
        b.parent.mkdir(parents=True, exist_ok=True)
        b.write_text(f.read_text(encoding="utf-8"), encoding="utf-8")
        backups[f] = b

    results = []
    try:
        for m in MUT:
            f, b = m["file"], backups[m["file"]]
            orig = b.read_text(encoding="utf-8")
            if orig.count(m["old"]) != 1:
                print(f"[SKIP] {m['id']} 锚点命中 {orig.count(m['old'])} 次（应为 1）⇒ 锚点失效")
                results.append((m["id"], "ANCHOR_INVALID"))
                continue
            mutated = orig.replace(m["old"], m["new"], 1)
            if not _valid(mutated):
                print(f"[SKIP] {m['id']} 变异体语法非法 ⇒ 变异无效，不计入 KILLED")
                results.append((m["id"], "INVALID_SYNTAX"))
                continue
            f.write_text(mutated, encoding="utf-8")
            try:
                rc, out = _run()
            finally:
                f.write_text(orig, encoding="utf-8")
            status = "KILLED" if rc != 0 else "SURVIVED"
            results.append((m["id"], status))
            print(f"{'[OK]' if status == 'KILLED' else '[FAIL]'}  {m['id']} {status}  {m['name']}")
            for fl in [ln.strip() for ln in out.splitlines()
                       if ln.startswith(("FAILED", "ERROR"))]:
                print(f"      - {fl}")
            if not [ln for ln in out.splitlines() if ln.startswith(("FAILED", "ERROR"))] and rc != 0:
                print("      (无 FAILED 行但退出码非 0 —— 需人工看)")
            rc2, _ = _run()
            if rc2 != 0:
                print(f"[FAIL] 还原后基线不绿（{m['id']}）⇒ 中止")
                return 3
    finally:
        for f, b in backups.items():
            f.write_text(b.read_text(encoding="utf-8"), encoding="utf-8")

    for f, b in backups.items():
        if f.read_text(encoding="utf-8") != b.read_text(encoding="utf-8"):
            print(f"[FAIL] {f.name} 还原不一致")
            return 4

    print("\n" + "=" * 68)
    surv = [r for r in results if r[1] != "KILLED"]
    print(f"KILLED    : {len(results) - len(surv)}/{len(MUT)}")
    print(f"非 KILLED : {[r[0] for r in surv]}")
    if surv:
        print("\n[FAIL] 有变异未被杀死 ⇒ 守卫有盲区，不可提交。")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
