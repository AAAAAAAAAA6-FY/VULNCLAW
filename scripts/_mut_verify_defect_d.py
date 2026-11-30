# -*- coding: utf-8 -*-
"""缺陷 D 变异验证（M11/M12）。"""
from __future__ import annotations

import ast
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
GUARD = "tests/test_defect_d_subdomain_task_log.py"
TASKGEN = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_taskgen.py"

FIXED_LOG = (
    '                    f" → 计划 {_planned} 个，实际入队 {_actual} 个{_trunc}"\n'
)
MUT = [
    {"id": "M11", "name": "把日志改回报计划积（复原缺陷）",
     "old": '                _actual = tasks_added - _sub_before\n',
     "new": '                _actual = len(_sub_targets) * len(_sub_engines)\n'},
    {"id": "M12", "name": "删掉 :1783 的截断 warning",
     "old": '                        logger.warning(f"   [任务上限] 已达 max_total_tasks={_total_cap}，子域任务截断")\n',
     "new": '                        pass  # 变异体：删掉 warning\n'},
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

    bak = ROOT / "_runtime_cache" / "verify" / "taskgen.dbak"
    bak.parent.mkdir(parents=True, exist_ok=True)
    orig = TASKGEN.read_text(encoding="utf-8")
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
            TASKGEN.write_text(mutated, encoding="utf-8")
            try:
                rc, out = _run()
            finally:
                TASKGEN.write_text(orig, encoding="utf-8")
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
        TASKGEN.write_text(orig, encoding="utf-8")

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
