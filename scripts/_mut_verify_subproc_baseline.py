# -*- coding: utf-8 -*-
"""项 1 变异验证：subprocess 豁免登记的守卫有效性（M-SB1 / M-SB2）。

与任务书的 A 方案（抬基线）对应，本处按**实际采用的 B 方案（登记进 allowlist）**设计：
  · M-SB1  从清单里删掉 `_mut_verify_defect_i.py` ⇒ 守卫必须红，且失败信息点名该文件
  · M-SB2  把基线 `_SCRIPTS_SUBPROCESS_BASELINE` 从 36 改成 40（松弛）⇒ 守卫**仍应绿**
            （这是允许的松弛，但必须在交回时**如实说明余量**，不许写成"刚好等于实测值"）
  · M-SB3  把清单里的名字改成不存在的（幽灵条目）⇒ 清单守卫（如有）必须红
"""
from __future__ import annotations

import ast
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
GUARD = "tests/test_tool_wiring_regressions.py"
TARGET = ROOT / "tests" / "test_tool_wiring_regressions.py"

ENTRY_I = '    "_mut_verify_defect_i.py": "缺陷 I（max_payloads=None 哨兵）变异验证",\n'
BASELINE = "_SCRIPTS_SUBPROCESS_BASELINE = 36   # 真实工具脚本（实测 36，余量 0）\n"

MUT = [
    {"id": "M-SB1", "name": "从 allowlist 删掉 _mut_verify_defect_i.py ⇒ 必须红",
     "old": ENTRY_I, "new": "", "expect": "RED"},
    {"id": "M-SB2", "name": "基线 36→40（松弛）⇒ 仍应绿（须如实说明余量）",
     "old": BASELINE,
     "new": "_SCRIPTS_SUBPROCESS_BASELINE = 40   # 变异体：松弛\n", "expect": "GREEN"},
    {"id": "M-SB3", "name": "把清单条目改名成幽灵名 ⇒ 必须红",
     "old": ENTRY_I,
     "new": '    "_mut_verify_defect_i_renamed.py": "缺陷 I（max_payloads=None 哨兵）变异验证",\n',
     "expect": "RED"},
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
    code, out = _run()
    if code != 0:
        print("[FAIL] 基线不绿：")
        print(out[-1500:])
        return 2
    print("[OK] 基线全绿\n")

    orig = TARGET.read_text(encoding="utf-8")
    bak = ROOT / "_runtime_cache" / "verify" / "wiring.sbak"
    bak.parent.mkdir(parents=True, exist_ok=True)
    bak.write_text(orig, encoding="utf-8")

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
            TARGET.write_text(mutated, encoding="utf-8")
            try:
                rc, out = _run()
            finally:
                TARGET.write_text(orig, encoding="utf-8")

            red = rc != 0
            ok = (m["expect"] == "RED" and red) or (m["expect"] == "GREEN" and not red)
            st = "OK" if ok else "WRONG"
            results.append((m["id"], st))
            print(f"{'[OK]' if ok else '[FAIL]'}  {m['id']} {st}  {m['name']}"
                  f"  (期望={m['expect']} 实际={'RED' if red else 'GREEN'})")
            for fl in [ln.strip() for ln in out.splitlines()
                       if ln.startswith(("FAILED", "ERROR"))]:
                print(f"      - {fl}")
            if red:
                # 打印关键断言行，确认是"被守护的行为"而非解析失败
                for ln in out.splitlines():
                    if "增长到" in ln or "AssertionError" in ln:
                        print(f"      断言> {ln.strip()[:160]}")
            if _run()[0] != 0:
                print(f"[FAIL] 还原后基线不绿（{m['id']}）")
                return 3
    finally:
        TARGET.write_text(orig, encoding="utf-8")

    print("\n" + "=" * 68)
    bad = [r for r in results if r[1] != "OK"]
    print(f"符合预期 : {len(results) - len(bad)}/{len(MUT)}")
    print(f"不符预期 : {[r[0] for r in bad]}")
    if bad:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
