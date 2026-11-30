r"""R4 变异验证：T2-5 档位路由「真会切走」断言（`tests/test_sp23_tier_router.py`）。

任务书：`_runtime_cache/handoffs/CODEBUDDY_GUARD_REPAIR.md` §R4

三条变异都必须 RED：
  M-TR1 `get_client_for_tier` 开头早退 `return await self.get_client()`
         （无视档位与冷却，永远走全量池）
  M-TR2 候选选择改成「永远用 keys[0]」（忽略 available / cooldown_until）
  M-TR3 把守卫自己的 `!=` 断言改成 `==`（**自检**：证明它在断言「换厂商」这个行为，
         而不是压根没执行 / 前提不成立）

⚠️ M-TR3 是本项最重要的一条 —— 若它**不红**，说明守卫根本没被触发
   （多半是被 `pytest.skip` 跳过了），那 M-TR1/M-TR2 的 GREEN 也毫无意义。

⚠️ 本脚本**只改工作区并在 finally 逐字节还原**，不改仓库语义。
⚠️ 用 Write 直写（heredoc 会吞转义）。

⚠️⚠️ ROOT 用 `parents[1]` —— 本文件在 **`scripts/`** 下（不是 `_runtime_cache/verify/`）。
   我第一版写成 `parents[2]` ⇒ 算出 `C:\Users\39624\Desktop` ⇒
   pytest 报 "file or directory not found"。**这是我今天第二次犯 parents 层级错**
   （上一次在 `_runtime_cache/verify/` 下的探针，用 `parents[1]` 算出 `_runtime_cache`）。
   ⇒ **层级不是固定的，取决于文件在哪一层**。基线检查立刻抓住了它（响亮失败）。
"""
import ast
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
BALANCER = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "provider_balancer.py"
GUARD_FILE = ROOT / "tests" / "test_sp23_tier_router.py"
GUARD_REL = "tests/test_sp23_tier_router.py"

# ---- M-TR1：档位路由开头早退 -----------------------------------------------
TR1_OLD = ('        try:\n'
            '            if tier not in ("cheap", "expensive"):\n')
TR1_NEW = ('        try:\n'
            '            return await self.get_client()  # 变异体：无视档位，永远全量池\n'
            '            if tier not in ("cheap", "expensive"):\n')

# ---- M-TR2：候选选择只用 keys[0] ------------------------------------------
TR2_OLD = '            return await self._select_client(keys)\n'
TR2_NEW = ('            return await self._select_client([keys[0]])  # 变异体：忽略可用性/冷却\n')

# ---- M-TR3：把守卫自己的断言扭成永真 --------------------------------------
# ⚠️ 只改**运算符**、不改消息文本 ⇒ 变异后失败消息会与事实相反
#    （消息仍写「路由却仍返回同一厂商」，而断言失败恰恰说明**换了**厂商）。
#    ⇒ 这不影响结论（M-TR3 RED 正是「守卫在断言换厂商」的证据），
#    但报告里必须如实标注这一点，别让后人被消息文本误导。
TR3_OLD = '    assert p1.split("::")[0] != p0.split("::")[0], (\n'
TR3_NEW = '    assert p1.split("::")[0] == p0.split("::")[0], (\n'

MUTATIONS = [
    {"id": "M-TR1", "name": "档位路由开头早退（无视档位与冷却）",
     "path": BALANCER, "old": TR1_OLD, "new": TR1_NEW},
    {"id": "M-TR2", "name": "候选选择只用 keys[0]（忽略 available/cooldown）",
     "path": BALANCER, "old": TR2_OLD, "new": TR2_NEW},
    {"id": "M-TR3", "name": "【自检】把守卫的 != 断言改成 ==",
     "path": GUARD_FILE, "old": TR3_OLD, "new": TR3_NEW},
]


def _run():
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", GUARD_REL, "-q", "--no-header",
         "-p", "no:randomly", "-rs"],
        cwd=str(ROOT), capture_output=True, text=True,
        encoding="utf-8", errors="replace", env=env,
    )
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def main():
    rc, out = _run()
    if rc != 0:
        print("[FAIL] 基线不绿：")
        print(out[-1800:])
        return 2
    # ⚠️ 必须确认**没有 skip** —— 被 skip 时 :147-149 从未执行，
    #    后面所有变异结果都无意义（任务书 §R4 明确要求先确认）。
    skipped = [ln.strip() for ln in out.splitlines() if ln.startswith("SKIPPED")]
    if skipped:
        print("[FAIL] 本机该文件有 skip 记录，守卫的「真会切走」断言可能未执行：")
        for s in skipped[:5]:
            print("   ", s)
        return 3
    print("[OK]  基线全绿且无 skip")

    origs = {p: p.read_text(encoding="utf-8")
             for p in (BALANCER, GUARD_FILE)}
    bak_dir = ROOT / "_runtime_cache" / "verify"
    bak_dir.mkdir(parents=True, exist_ok=True)

    results = []
    try:
        for m in MUTATIONS:
            target = m["path"]
            orig = origs[target]
            if orig.count(m["old"]) != 1:
                print(f"[SKIP] {m['id']} 锚点命中 {orig.count(m['old'])} 次（须恰好 1）")
                results.append((m["id"], "ANCHOR_INVALID"))
                continue
            mutated = orig.replace(m["old"], m["new"], 1)
            try:
                ast.parse(mutated)
            except SyntaxError as exc:
                print(f"[SKIP] {m['id']} 语法非法 ⇒ 变异无效: {exc.msg}@{exc.lineno}")
                results.append((m["id"], "INVALID_SYNTAX"))
                continue
            target.write_text(mutated, encoding="utf-8")
            try:
                rc, out = _run()
            finally:
                target.write_text(orig, encoding="utf-8")
            killed = rc != 0
            results.append((m["id"], "KILLED" if killed else "SURVIVED"))
            print(f"[{'OK' if killed else 'FAIL'}]  {m['id']} "
                  f"{'KILLED' if killed else 'SURVIVED'}  {m['name']}")
            for line in out.splitlines():
                if line.startswith(("FAILED", "ERROR")):
                    print(f"      - {line.strip()[:110]}")
            for line in out.splitlines():
                if line.startswith("E ") and "assert" in line.lower():
                    print(f"      断言> {line.strip()[:160]}")
                    break
    finally:
        for p, text in origs.items():
            p.write_text(text, encoding="utf-8")

    for p, text in origs.items():
        assert p.read_text(encoding="utf-8") == text, f"还原失败：{p}"
    print("[OK]  两个源文件已按字节还原")
    # ⚠️ 已知副作用：`core.autocrlf=true` 下，写回会让 git 的 stat 缓存失效
    #   ⇒ `git status` 显示 ` M`，但 `git diff --numstat` **为空**（内容零改动）。
    #   ⚠️ `git update-index --refresh` **消不掉**这个假象，
    #   必须 `git checkout -- <该文件>` 让 git 重新写一遍。
    touched = " ".join(str(p.relative_to(ROOT).as_posix()) for p in origs)
    print(f"[提示] 若 `git status` 仍显示 M 且 `git diff --numstat` 为空，"
          f"执行：git checkout -- {touched}")

    valid = [s for _, s in results if s in ("KILLED", "SURVIVED")]
    killed = [i for i, s in results if s == "KILLED"]
    bad = [(i, s) for i, s in results if s not in ("KILLED",)]
    print()
    print(f"KILLED {len(killed)}/{len(valid)}"
          + (f"   非 KILLED: {bad}" if bad else "   全部"))
    return 0 if (valid and not bad) else 1


if __name__ == "__main__":
    sys.exit(main())