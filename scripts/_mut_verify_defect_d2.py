# -*- coding: utf-8 -*-
"""项 2 变异验证：缺陷 D 的**运行时**守卫（M-D1 ~ M-D5，2026-10-11 扩到 5 条）。

  · M-D4 / M-D5 由 GUARD_REPAIR R1 新增的两条运行时断言负责：
      M-D4 `return` 前多 `tasks_added += 1`（计数器虚高）
      M-D5 `_trunc` 判据 `<` → `<=`（未截断却标「（截断）」）

  原始三条：

  · M-D1 保留 `_actual` 赋值、**只把日志换回 `{_planned}`** ⇒ 必须 KILLED
          （这是 DSH 的 M-D*，原先 SURVIVED —— 本守卫的存在理由）
  · M-D2  `_actual = _planned`（把增量算成计划积）      ⇒ 必须 KILLED
  · M-D3  把截断场景改成不截断（cap 足够大）⇒ 新守卫必须**因场景断言失败而红**，
          不得静默通过（防场景退化导致假绿）
"""
from __future__ import annotations

import ast
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
GUARD = "tests/test_defect_d_subdomain_task_log.py"
TASKGEN = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_taskgen.py"

LOG_ACTUAL = '            f" → 计划 {_planned} 个，实际入队 {_actual} 个{_trunc}"\n'
LOG_PLANNED = '            f" → 计划 {_planned} 个，实际入队 {_planned} 个{_trunc}"\n'
ACTUAL_CALC = "        _actual = tasks_added - _sub_before\n"
ACTUAL_WRONG = "        _actual = _planned\n"
# ⚠️ M-D3 改的是**测试里的场景**（cap 足够大 ⇒ 不截断），不是源码。
#    目的：验证「前提守卫」真的起作用 —— 场景一旦退化，
#    `assert actual < planned` 必须红，**不得静默变成假绿**。
TESTFILE = ROOT / "tests" / "test_defect_d_subdomain_task_log.py"
SCENE = "        cap = 5                                        # ⇒ 实际只入队 5\n"
SCENE_NOTRUNC = "        cap = 999                                      # 变异体：不触发截断\n"

SCENE_NOTRUNC = "        cap = 999                                      # 变异体：不触发截断\n"

# ---- 2026-10-11 GUARD_REPAIR R1 新增两条 --------------------------------------
# M-D4：`return` 前多一个 `tasks_added += 1` ⇒ **队列没多入队但计数器虚高**。
#   日志与队列会**同时**变大 ⇒ 只查日志文本的守卫抓不到，
#   只有恒等式「返回值 == len(added)」会破（= R1 新断言的职责）。
RETURN_STMT = "    return tasks_added - _sub_before\n"
RETURN_BUMPED = ("        tasks_added += 1  # 变异体：计数器虚高（队列并未多入队）\n"
                 "    return tasks_added - _sub_before\n")

# M-D5：`_trunc` 判据 `<` 退化成 `<=` ⇒ 在「额度充足、真没截断」的场景下
#   日志会凭空多出「（截断）」与「（上限 max_total_tasks=…）」。
#   既有三条日志断言（实际/计划数）**都不查 _trunc** ⇒ 无人报警。
TRUNC_LT = '        _trunc = "（截断）" if _actual < _planned else ""\n'
TRUNC_LE = '        _trunc = "（截断）" if _actual <= _planned else ""\n'

MUT = [
    {"id": "M-D1", "name": "只把日志换回 {_planned}（保留 _actual 赋值）",
     "old": LOG_ACTUAL, "new": LOG_PLANNED, "expect": "RED"},
    {"id": "M-D2", "name": "_actual = _planned（增量算成计划积）",
     "old": ACTUAL_CALC, "new": ACTUAL_WRONG, "expect": "RED"},
    {"id": "M-D3", "name": "场景退化：cap 足够大（不截断）⇒ 必须因场景断言失败而红",
     "old": SCENE, "new": SCENE_NOTRUNC, "expect": "RED",
     "file": "test"},
    {"id": "M-D4", "name": "return 前 tasks_added += 1（计数器虚高，队列没多入队）",
     "old": RETURN_STMT, "new": RETURN_BUMPED, "expect": "RED"},
    {"id": "M-D5", "name": "_trunc 判据 < 退化成 <= （未截断却标截断）",
     "old": TRUNC_LT, "new": TRUNC_LE, "expect": "RED"},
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

    orig_src = TASKGEN.read_text(encoding="utf-8")
    orig_test = TESTFILE.read_text(encoding="utf-8")
    baks = {
        TASKGEN: ROOT / "_runtime_cache" / "verify" / "taskgen.item2.bak",
        TESTFILE: ROOT / "_runtime_cache" / "verify" / "testdefd.item2.bak",
    }
    for f, b in baks.items():
        b.parent.mkdir(parents=True, exist_ok=True)
    baks[TASKGEN].write_text(orig_src, encoding="utf-8")
    baks[TESTFILE].write_text(orig_test, encoding="utf-8")

    results = []
    try:
        for m in MUT:
            target = TESTFILE if m.get("file") == "test" else TASKGEN
            orig = orig_test if target is TESTFILE else orig_src
            if orig.count(m["old"]) != 1:
                print(f"[SKIP] {m['id']} 锚点命中 {orig.count(m['old'])} 次")
                results.append((m["id"], "ANCHOR_INVALID"))
                continue
            mutated = orig.replace(m["old"], m["new"], 1)
            if not _valid(mutated):
                print(f"[SKIP] {m['id']} 语法非法 ⇒ 变异无效")
                results.append((m["id"], "INVALID_SYNTAX"))
                continue
            target.write_text(mutated, encoding="utf-8")
            try:
                rc, out = _run()
            finally:
                target.write_text(orig, encoding="utf-8")
            red = rc != 0
            ok = (m["expect"] == "RED" and red)
            results.append((m["id"], "OK" if ok else "WRONG"))
            print(f"{'[OK]' if ok else '[FAIL]'}  {m['id']} {red and 'RED' or 'GREEN'}  {m['name']}"
                  f"  [目标={target.name}]")
            for fl in [ln.strip() for ln in out.splitlines()
                       if ln.startswith(("FAILED", "ERROR"))]:
                print(f"      - {fl}")
            if red:
                for ln in out.splitlines():
                    if ln.strip().startswith("E ") and "AssertionError" in ln:
                        print(f"      断言> {ln.strip()[:170]}")
                        break
            if _run()[0] != 0:
                print(f"[FAIL] 还原后基线不绿（{m['id']}）")
                return 3
    finally:
        TASKGEN.write_text(orig_src, encoding="utf-8")
        TESTFILE.write_text(orig_test, encoding="utf-8")

    print("\n" + "=" * 68)
    bad = [r for r in results if r[1] != "OK"]
    print(f"符合预期 : {len(results) - len(bad)}/{len(MUT)}")
    print(f"不符预期 : {[r[0] for r in bad]}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())