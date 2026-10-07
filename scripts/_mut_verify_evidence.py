# -*- coding: utf-8 -*-
"""变异验证：确认 tests/test_regression_evidence_guard.py 真的会拦截。

沿用批次 1/2/T4 的纪律：
  · 每条变异必须 KILLED；SURVIVED 一律拒收并追根因
  · 锚点命中数必须 == 1，命中 0 是**锚点失效**，不能误判成「守卫有洞」
  · 每条变异后立刻复跑基线，确认还原干净
"""
from __future__ import annotations

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
UTILS = ROOT / "src" / "vulnclaw" / "core" / "utils.py"
GUARD = "tests/test_regression_evidence_guard.py"

RECURSIVE_ANCHOR = (
    "        for p in _glob.glob(os.path.join(base, \"*\")):\n"
)
RECURSIVE_REPL = (
    "        for p in _glob.glob(os.path.join(base, \"**\", \"*\"), recursive=True):\n"
)

MUTATIONS = [
    {
        "id": "M1",
        "name": "把根目录归档扫描改成递归（这正是凭证被子目录zip 带走的那一步）",
        "anchor": RECURSIVE_ANCHOR,
        "replacement": RECURSIVE_REPL,
        "expect": "KILLED",
        "why": "一旦改递归，_runtime_cache 子目录（含 verify/）里的验收凭证会被 zip 走，"
               "本守卫存在的全部前提消失。",
    },
    {
        "id": "M2",
        "name": "删掉归档表里 xml 那一条说明（把凭证当过程文件的根因）",
        "anchor": "      | 根目录杂项 + `*.tmp/.bak/.old`    | `_runtime_cache/misc_archive.zip` | zip      |\n",
        "replacement": "",
        "expect": "KILLED",
        "why": "对应批次 1 的M9（元态删披露短语）：机制写在文档里，"
               "守卫要确保这份文档持续存在，别让后人重新踩。",
    },
]


def _run_guard() -> tuple[int, str]:
    p = subprocess.run(
        [sys.executable, "-m", "pytest", GUARD, "-q", "--no-header", "-p", "no:cacheprovider"],
        cwd=str(ROOT), capture_output=True, text=True)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def main() -> int:
    if "--list" in sys.argv:
        for m in MUTATIONS:
            print(f"  {m['id']}  {m['name']}  (expect {m['expect']})")
        return 0

    code, out = _run_guard()
    if code != 0:
        print("❌ 基线守卫本就不绿，无法做变异归因：")
        print(out[-2500:])
        return 2
    print(f"✅ 基线守卫全绿（{GUARD}）\n")

    original = UTILS.read_text(encoding="utf-8")
    results = []
    ok = True
    for m in MUTATIONS:
        anchor = m["anchor"]
        n = original.count(anchor)
        if n != 1:
            print(f"⚠️  {m['id']} 锚点命中 {n} 次（应为 1）⇒ 锚点失效，**不执行**")
            results.append((m["id"], "ANCHOR_INVALID"))
            ok = False
            continue
        mutated = original.replace(anchor, m["replacement"], 1)
        UTILS.write_text(mutated, encoding="utf-8")
        try:
            rc, out = _run_guard()
        finally:
            UTILS.write_text(original, encoding="utf-8")

        status = "KILLED" if rc != 0 else "SURVIVED"
        results.append((m["id"], status))
        if status == "SURVIVED":
            ok = False
        first = next((ln.strip() for ln in out.splitlines()
                      if ln.startswith(("FAILED", "ERROR"))), "")
        print(f"{'✅' if status == 'KILLED' else '❌'}  {m['id']} {status}  {m['name']}")
        if first:
            print(f"      └─ {first}")

        rc2, _ = _run_guard()
        if rc2 != 0:
            print(f"❌ 还原后基线不绿（{m['id']}）⇒ 还原不可靠，中止")
            return 3

    print("\n" + "=" * 68)
    killed = [r for r in results if r[1] == "KILLED"]
    surv = [r for r in results if r[1] == "SURVIVED"]
    inval = [r for r in results if r[1] not in ("KILLED", "SURVIVED")]
    print(f"KILLED   : {len(killed)}/{len(MUTATIONS)}")
    print(f"SURVIVED : {len(surv)}  {[r[0] for r in surv]}")
    print(f"锚点失效 : {len(inval)}  {[r[0] for r in inval]}")
    if surv:
        print("\n❌ 有变异存活 ⇒ 守卫有盲区，不可接受。")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
