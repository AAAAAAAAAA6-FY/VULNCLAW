# -*- coding: utf-8 -*-
"""缺陷 I 变异验证（M16/M17/M18）。

规矩（2026-10-09 起）：
  · 变异体**语法必须合法**，否则 INVALID_SYNTAX、不计入 KILLED
  · 打印**全部** FAILED 行
  · 变异表不得有逐字节相同的条目（脚本启动自查）
"""
from __future__ import annotations

import ast
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
GUARD = "tests/test_defect_i_payload_none_cap.py tests/test_ssrf_payload_coverage.py"
BASE = ROOT / "src" / "vulnclaw" / "engines" / "base.py"

FIXED = ("            result = payloads[:half] if max_count is None "
         "else payloads[:min(half, max_count)]\n")
ORIG = "            result = payloads[:min(half, max_count)]\n"

MUT = [
    {"id": "M16", "file": BASE, "name": "把 :567 改回 min(half, max_count)（复原缺陷）",
     "old": FIXED, "new": ORIG},
    {"id": "M17", "file": BASE, "name": "无条件取前一半（把整数上限也一起去掉）",
     "old": FIXED, "new": "            result = payloads[:half]\n"},
    {"id": "M18", "file": BASE, "name": "None 时返回空列表（过度收紧）",
     "old": FIXED, "new": "            result = [] if max_count is None else payloads[:min(half, max_count)]\n"},
]


def _run() -> tuple[int, str]:
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    p = subprocess.run([sys.executable, "-m", "pytest", *GUARD.split(), "-q",
                        "--no-header", "-p", "no:cacheprovider"], cwd=str(ROOT),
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


def _self_check() -> None:
    seen = {}
    for m in MUT:
        key = (m["old"], m["new"])
        if key in seen:
            raise SystemExit(f"变异表重复：{m['id']} 与 {seen[key]}")
        seen[key] = m["id"]


def main() -> int:
    if "--list" in sys.argv:
        for m in MUT:
            print(f"  {m['id']}  {m['name']}")
        return 0

    _self_check()
    code, out = _run()
    if code != 0:
        print("[FAIL] 基线不绿，无法归因：")
        print(out[-2000:])
        return 2
    print("[OK] 基线全绿\n")

    backups = {}
    for f in {m["file"] for m in MUT}:
        b = ROOT / "_runtime_cache" / "verify" / (f.stem + ".ibak")
        b.parent.mkdir(parents=True, exist_ok=True)
        b.write_text(f.read_text(encoding="utf-8"), encoding="utf-8")
        backups[f] = b

    results = []
    try:
        for m in MUT:
            f, b = m["file"], backups[m["file"]]
            orig = b.read_text(encoding="utf-8")
            if orig.count(m["old"]) != 1:
                print(f"[SKIP] {m['id']} 锚点命中 {orig.count(m['old'])} 次（应为 1）")
                results.append((m["id"], "ANCHOR_INVALID"))
                continue
            mutated = orig.replace(m["old"], m["new"], 1)
            if not _valid(mutated):
                print(f"[SKIP] {m['id']} 语法非法 ⇒ 变异无效")
                results.append((m["id"], "INVALID_SYNTAX"))
                continue
            f.write_text(mutated, encoding="utf-8")
            try:
                rc, out = _run()
            finally:
                f.write_text(orig, encoding="utf-8")
            st = "KILLED" if rc != 0 else "SURVIVED"
            results.append((m["id"], st))
            print(f"{'[OK]' if st == 'KILLED' else '[FAIL]'}  {m['id']} {st}  {m['name']}")
            for fl in [ln.strip() for ln in out.splitlines()
                       if ln.startswith(("FAILED", "ERROR"))]:
                print(f"      - {fl}")
            if rc != 0 and not [ln for ln in out.splitlines() if ln.startswith(("FAILED", "ERROR"))]:
                print("      (无 FAILED 行但退出码非 0 —— 需人工看)")
            if _run()[0] != 0:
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
