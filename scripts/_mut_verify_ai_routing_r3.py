"""C2 §R3 变异验证：T1-3「候选状态必须真的传出去」的守卫。

三条变异都必须让**新 AST 判据** RED：
  M3-a warning 实参改成 `keys`（不再传候选状态）
  M3-b `_cand_state` 的字段改名 `cooldown_remaining` → `cooldown`
  M3-c 只报第一个候选 `dict(list(_cand_state.items())[:1])`

⭐ **额外做一件事：本脚本会重建「旧子串判据」并对它跑同一批变异**，
用来**坐实「灯是假的」** —— 即旧判据在这些变异下**仍然全绿**。
这是任务书的核心论点，不验证等于只是照做。

⚠️ 用 Write 直写（heredoc 会吞转义）。ROOT = parents[1]（本文件在 scripts/ 下）。
"""
import ast
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
BALANCER = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "provider_balancer.py"
GUARD_REL = "tests/test_batch1_disclosure_guards.py"

# ---- 三条变异 ---------------------------------------------------------------
A_OLD = "                    tier, _cand_state,\n"
A_NEW = "                    tier, keys,  # 变异体：不再传候选状态\n"

B_OLD = '                        "cooldown_remaining": max(0.0, round(_cd - now, 1)),\n'
B_NEW = '                        "cooldown": max(0.0, round(_cd - now, 1)),  # 变异体：改名\n'

C_OLD = "                    tier, _cand_state,\n"
C_NEW = ("                    tier, dict(list(_cand_state.items())[:1]),  # 变异体：只报第一个\n")

MUTATIONS = [
    {"id": "M3-a", "name": "warning 实参改传 keys", "old": A_OLD, "new": A_NEW},
    {"id": "M3-b", "name": "字段改名 cooldown_remaining → cooldown",
     "old": B_OLD, "new": B_NEW},
    {"id": "M3-c", "name": "只报第一个候选", "old": C_OLD, "new": C_NEW},
]

# ---- 重建「旧子串判据」（用于坐实灯是假的）--------------------------------
LEGACY_PROBE = '''
import pathlib, sys
SRC = pathlib.Path(r"{bal}") .read_text(encoding="utf-8")
assert "cooldown_remaining" in SRC, "no cd"
assert "available" in SRC, "no avail"
print("LEGACY_GREEN")
'''


def _run_guard():
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    p = subprocess.run(
        [sys.executable, "-m", "pytest", GUARD_REL, "-q", "--no-header",
         "-p", "no:randomly"],
        cwd=str(ROOT), capture_output=True, text=True,
        encoding="utf-8", errors="replace", env=env)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def _run_legacy():
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    code = LEGACY_PROBE.format(bal=str(BALANCER))
    p = subprocess.run([sys.executable, "-c", code], cwd=str(ROOT),
                       capture_output=True, text=True,
                       encoding="utf-8", errors="replace", env=env)
    return "LEGACY_GREEN" in (p.stdout or "")


def main():
    rc, out = _run_guard()
    if rc != 0:
        print("[FAIL] 基线不绿：")
        print(out[-1500:])
        return 2
    print("[OK]  基线全绿")
    print(f"[基线] 旧子串判据此刻 = {'绿' if _run_legacy() else '红'}（应当是绿）")

    orig = BALANCER.read_text(encoding="utf-8")
    results = []
    try:
        for m in MUTATIONS:
            if orig.count(m["old"]) != 1:
                print(f"[SKIP] {m['id']} 锚点命中 {orig.count(m['old'])} 次")
                results.append((m["id"], "ANCHOR_INVALID"))
                continue
            mutated = orig.replace(m["old"], m["new"], 1)
            try:
                ast.parse(mutated)
            except SyntaxError as exc:
                print(f"[SKIP] {m['id']} 语法非法: {exc.msg}@{exc.lineno}")
                results.append((m["id"], "INVALID_SYNTAX"))
                continue
            BALANCER.write_text(mutated, encoding="utf-8")
            try:
                rc, out = _run_guard()
                legacy_green = _run_legacy()
            finally:
                BALANCER.write_text(orig, encoding="utf-8")

            killed = rc != 0
            results.append((m["id"], "KILLED" if killed else "SURVIVED"))
            print(f"[{'OK' if killed else 'FAIL'}]  {m['id']} "
                  f"{'KILLED' if killed else 'SURVIVED'}  {m['name']}")
            print(f"      旧子串判据 = {'绿（假灯坐实）' if legacy_green else '红'}")
            for line in out.splitlines():
                if line.startswith(("FAILED", "ERROR")):
                    print(f"      - {line.strip()[:100]}")
            for line in out.splitlines():
                if line.startswith("E ") and "assert" in line.lower():
                    print(f"      断言> {line.strip()[:165]}")
                    break
    finally:
        BALANCER.write_text(orig, encoding="utf-8")

    assert BALANCER.read_text(encoding="utf-8") == orig, "还原失败！"
    print("[OK]  源文件已按字节还原")
    print("[提示] 若 `git status` 仍显示 M 且 `git diff --numstat` 为空，"
          "执行: git checkout -- src/vulnclaw/ai/orchestration/provider_balancer.py")

    valid = [s for _, s in results if s in ("KILLED", "SURVIVED")]
    killed = [i for i, s in results if s == "KILLED"]
    bad = [(i, s) for i, s in results if s not in ("KILLED",)]
    print()
    print(f"KILLED {len(killed)}/{len(valid)}"
          + (f"   非 KILLED: {bad}" if bad else "   全部"))
    return 0 if (valid and not bad) else 1


if __name__ == "__main__":
    sys.exit(main())