# -*- coding: utf-8 -*-
# -*- coding: utf-8 -*-
"""对 tests/test_jwt_weak_secret.py 的 scan 路径守卫做变异验证（2026-10-06）。

纪律：没差异 ≠ 没问题。每个变异必须让对应守卫变红（KILLED），
否则说明该守卫是"假绿"，必须修到能抓为止。

变异清单：
  M1 尾部截断   : `for secret in self.WEAK_SECRETS:` -> `[:50]`
  M2 恒 None     : `_jwt_crack` 直接 return None（分支彻底不产出）
  M3 alg 分支取反: `if not alg.startswith("HS")` -> `if alg.startswith("HS")`
  M4 误报        : 签名比对失效（去掉签名等值判断）
  EQ alg 过滤删除: 删除整段 HS 过滤（**等价变异**，见下方 EQ1 说明）

EQ1 等价变异说明（2026-10-06 实测）
----------------------------------
首版把 M3 写成「删掉整段 `if not alg.startswith("HS"): return None`」，
结果 **SURVIVED**。排查后确认这不是守卫失效，而是**等价变异**：
删掉 HS 过滤后，`mapping.get(alg)` 对任何非 HS* 算法仍返回 None，
下一行 `if digestmod is None: return None` 照样拦住
⇒ 两道防线行为冗余，**任何行为级断言都无法区分**。

工程含义（非缺陷，而是防御深度）：
  ① `mapping` 兜底是 HS 过滤的**后备保险** —— 即使 HS 过滤被误删，
     只要mapping 里没被误加非 HS 算法，行为不变；
  ② 但若维护者将来把 `"RS256": hashlib.sha256` 误加进 mapping，
     HS 过滤就是**唯一**能拦住非对称算法被当 HMAC 爆破的那道闸。
  ⇒ 因此 M3 改用**非等价**的等价物「分支取反」来真正验证
     「HS* 必须进爆破分支」这条语义；EQ1 作为记录保留。
"""
from __future__ import annotations

import ast
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "src" / "vulnclaw" / "engines" / "auth_token_engines.py"
BACKUP = TARGET.with_suffix(".py.mutbak")

VENV_PY = ROOT / "venv" / "Scripts" / "python.exe"
if not VENV_PY.exists():
    VENV_PY = sys.executable

MUTATIONS = [
    (
        "M1_scan_tail_truncation",
        "字典尾部截断 [:50]",
        "        for secret in self.WEAK_SECRETS:\n"
        "            mac = hmac.new(secret.encode(), signing_input, digestmod).digest()",
        "        for secret in self.WEAK_SECRETS[:50]:\n"
        "            mac = hmac.new(secret.encode(), signing_input, digestmod).digest()",
    ),
    (
        "M2_crack_always_none",
        "_jwt_crack 恒返回 None（分支彻底不产出）",
        "        signing_input = f\"{parts[0]}.{parts[1]}\".encode()\n"
        "        for secret in self.WEAK_SECRETS:",
        "        signing_input = f\"{parts[0]}.{parts[1]}\".encode()\n"
        "        return None  # MUTATION\n"
        "        for secret in self.WEAK_SECRETS:",
    ),
    (
        "M3_alg_branch_inverted",
        "alg 分支取反（HS* 被推出爆破分支）",
        "        if not alg.startswith(\"HS\"):\n            return None\n",
        "        if alg.startswith(\"HS\"):  # MUTATION(inverted)\n            return None\n",
    ),
    (
        "M4_false_positive",
        "签名比对失效（恒命中字典第一条）",
        "            if self._b64url_encode(mac) == parts[2]:\n"
        "                return secret\n"
        "        return None",
        "            if True:  # MUTATION\n"
        "                return secret\n"
        "        return None",
    ),
]

#: 等价变异：预期 SURVIVED，且**属于预期结果**（见文件头EQ1 说明）。
#:仍会实际执行并记录，用于佐证"两道防线冗余"这一结论不是猜的。
EQUIVALENT_MUTATIONS = [
    (
        "EQ1_alg_filter_removed",
        "删除整段 HS 过滤（等价变异，预期 SURVIVED）",
        "        if not alg.startswith(\"HS\"):\n            return None\n",
        "        # MUTATION(equivalent): HS 过滤被删除\n",
    ),
]


def run_tests() -> tuple[int, str]:
    proc = subprocess.run(
        [str(VENV_PY), "-m", "pytest", "tests/test_jwt_weak_secret.py",
         "-q", "-p", "no:warnings", "--tb=no"],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    return proc.returncode, (proc.stdout or "")[-1500:]


def execute(name: str, desc: str, old: str, new: str, original: str,
            expect_killed: bool) -> tuple[str, str]:
    """执行单个变异并返回 (status, note)。"""
    if old not in original:
        print(f"\n[{name}] {desc}\n  ⚠️ 锚点未命中，跳过")
        return "SKIP", "锚点未命中"

    mutated = original.replace(old, new, 1)
    try:
        ast.parse(mutated)
    except SyntaxError as e:
        print(f"\n[{name}] {desc}\n  ❌ 变异后语法错误: {e}")
        return "INVALID", f"语法错误: {e}"
    if mutated == original:
        print(f"\n[{name}] {desc}\n  ❌ replace 未生效")
        return "INVALID", "replace 未生效"

    TARGET.write_text(mutated, encoding="utf-8")
    try:
        readback = TARGET.read_text(encoding="utf-8")
        landed = new.strip().splitlines()[0][:60] in readback
        rc, out = run_tests()
        tail = out.strip().splitlines()[-1] if out.strip() else ""
        killed = rc != 0

        if expect_killed:
            status = "KILLED ✅" if killed else "SURVIVED ❌"
        else:
            status = "EQ-SURVIVED ✅" if not killed else "EQ-KILLED ⚠️"

        print(f"\n[{name}] {desc}")
        print(f"  改动落地={landed}  退出码={rc}  {status}")
        print(f"  尾部: {tail}")
        if expect_killed and not killed:
            print("  ⛔ 守卫未抓住该变异 ⇒ 该守卫无效，必须修")
        if not expect_killed:
            print("  ℹ️ 等价变异，SURVIVED 属预期结果（见文件头 EQ1）")
        return status, tail
    finally:
        shutil.copy2(BACKUP, TARGET)


def main() -> int:
    shutil.copy2(TARGET, BACKUP)
    original = TARGET.read_text(encoding="utf-8")

    print("=" * 72)
    print("基线（未变异）")
    print("=" * 72)
    rc, out = run_tests()
    print(out.strip().splitlines()[-1] if out.strip() else "(no output)")
    baseline_green = rc == 0
    print(f"基线退出码={rc}  {'✅ 绿（可作为对照）' if baseline_green else '❌ 基线就红，变异无意义'}")

    results = []
    for name, desc, old, new in MUTATIONS:
        status, note = execute(name, desc, old, new, original, expect_killed=True)
        results.append((name, desc, status, note, True))

    for name, desc, old, new in EQUIVALENT_MUTATIONS:
        status, note = execute(name, desc, old, new, original, expect_killed=False)
        results.append((name, desc, status, note, False))

    TARGET.write_text(original, encoding="utf-8")
    BACKUP.unlink(missing_ok=True)

    print("\n" + "=" * 72)
    print("变异验证汇总")
    print("=" * 72)
    real = [r for r in results if r[4]]
    killed_n = sum(1 for r in real if r[2].startswith("KILLED"))
    for name, desc, status, note, is_real in results:
        tag = "" if is_real else "  (等价变异)"
        print(f"  {status:14s} {name:26s} {desc}{tag}")

    print(f"\n  有效变异 KILLED {killed_n}/{len(real)}")
    eq = [r for r in results if not r[4]]
    for r in eq:
        print(f"  等价变异 {r[0]}: {r[2]}")

    if killed_n == len(real) and baseline_green:
        print("\n  ✅ 全部有效变异被抓住 ⇒ scan 路径守卫真实有效")
        print("  ℹ️ 等价变异 SURVIVED 已记录，属预期（防御深度冗余，非缺陷）")
        return 0
    print("\n  ❌ 存在未被抓住的有效变异/ 基线异常 ⇒ 守卫需返工")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())