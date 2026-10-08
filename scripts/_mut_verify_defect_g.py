# -*- coding: utf-8 -*-
"""缺陷 G 变异验证（M19/M20/M21）。"""
from __future__ import annotations

import ast
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
GUARD = "tests/test_defect_g_dynamic_mark_guard.py"
AUDIT = ROOT / "scripts" / "fixture_branch_audit.py"

FIXED_MARK = '        mark = "（含动态 type，未计全）" if dynamic else ""\n'
MUT = [
    {"id": "M19", "name": "把标记条件改回 if False（复原缺陷）",
     "old": FIXED_MARK,
     "new": '        mark = "（含动态 type，未计全）" if False else ""\n'},
    {"id": "M20", "name": "让 dynamic 恒为 True（过度标记，反向）",
     "old": "            types, dynamic = _type_literals(src, cls)\n",
     "new": "            types, dynamic = _type_literals(src, cls)\n            dynamic = True\n"},
    {"id": "M21", "name": "rows 元组退回 6 元（dynamic 又不存）",
     "old": "            meta[\"file\"], sorted(types), dynamic,\n",
     "new": "            meta[\"file\"], sorted(types),\n"},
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


def main() -> int:
    if "--list" in sys.argv:
        for m in MUT:
            print(f"  {m['id']}  {m['name']}")
        return 0

    code, out = _run()
    if code != 0:
        print("[FAIL] 基线不绿：")
        print(out[-1500:])
        return 2
    print("[OK] 基线全绿\n")

    bak = ROOT / "_runtime_cache" / "verify" / "audit.gbak"
    bak.parent.mkdir(parents=True, exist_ok=True)
    bak.write_text(AUDIT.read_text(encoding="utf-8"), encoding="utf-8")
    orig = bak.read_text(encoding="utf-8")

    results = []
    try:
        for m in MUT:
            if orig.count(m["old"]) != 1:
                print(f"[SKIP] {m['id']} 锚点命中 {orig.count(m['old'])} 次")
                results.append((m["id"], "ANCHOR_INVALID"))
                continue
            mutated = orig.replace(m["old"], m["new"], 1)
            if not _valid(mutated):
                print(f"[SKIP] {m['id']} 语法非法 ⇒ 变异无效")
                results.append((m["id"], "INVALID_SYNTAX"))
                continue
            AUDIT.write_text(mutated, encoding="utf-8")
            try:
                rc, out = _run()
            finally:
                AUDIT.write_text(orig, encoding="utf-8")
            st = "KILLED" if rc != 0 else "SURVIVED"
            results.append((m["id"], st))
            print(f"{'[OK]' if st == 'KILLED' else '[FAIL]'}  {m['id']} {st}  {m['name']}")
            for fl in [ln.strip() for ln in out.splitlines()
                       if ln.startswith(("FAILED", "ERROR"))]:
                print(f"      - {fl}")
            if _run()[0] != 0:
                print(f"[FAIL] 还原后基线不绿（{m['id']}）")
                return 3
    finally:
        AUDIT.write_text(orig, encoding="utf-8")

    print("\n" + "=" * 68)
    surv = [r for r in results if r[1] != "KILLED"]
    print(f"KILLED    : {len(results) - len(surv)}/{len(MUT)}")
    print(f"非 KILLED : {[r[0] for r in surv]}")
    if surv:
        print("\n[FAIL] 有变异未被杀死 ⇒ 不可提交。")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
