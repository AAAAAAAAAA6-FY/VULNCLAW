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
SRC_BASE = "_SRC_SUBPROCESS_BASELINE = 40\n"
BASELINE = "_SCRIPTS_SUBPROCESS_BASELINE = 36   # 真实工具脚本（实测 36，余量 0）\n"

MUT = [
    {"id": "M-SB1", "name": "从 allowlist 删掉 _mut_verify_defect_i.py ⇒ 必须红",
     "old": ENTRY_I, "new": "", "expect": "RED"},
    # ⚠️ 2026-10-11 GUARD_REPAIR R3：**期望从 GREEN 改成 RED**。
    #   原先这条变异是"如实记录余量"（36→40 时旧守卫仍绿），但那恰恰是**缺陷本身**：
    #   `<=` 是单向断言 ⇒ 抬基线完全不报警 ⇒ 36→40 区间的增长从此不可见。
    #   R3 补了 `scripts_total == _SCRIPTS_SUBPROCESS_BASELINE` 的锁，
    #   ⇒ 现在 36→40 必须红，且信息要点名"额度被放宽了"。
    {"id": "M-SB2", "name": "基线 36→40（放宽额度）⇒ 必须红并点名「额度被放宽」",
     "old": BASELINE,
     "new": "_SCRIPTS_SUBPROCESS_BASELINE = 40   # 变异体：放宽额度\n", "expect": "RED",
     "must_say": "额度被放宽"},
    {"id": "M-SB3", "name": "把清单条目改名成幽灵名 ⇒ 必须红",
     "old": ENTRY_I,
     "new": '    "_mut_verify_defect_i_renamed.py": "缺陷 I（max_payloads=None 哨兵）变异验证",\n',
     "expect": "RED"},
    # ---- 2026-10-11 扫描器全量审计：src 侧「余量必须显式声明」的新锁 ----
    #   src 侧基线 40 / 实测 36 ⇒ 余量 4（有意保留，见 `_ALLOWED_SRC_MARGIN`）。
    #   新锁断言的是**余量**而不是「基线 == 实测」，因此两条变异方向相反。
    {"id": "M-SR1", "name": "src 基线 40→44（余量变 8，放宽额度）⇒ 必须红",
     "old": SRC_BASE,
     "new": "_SRC_SUBPROCESS_BASELINE = 44   # 变异体：放宽额度\n",
     "expect": "RED", "must_say": "余量**变大**"},
    {"id": "M-SR2", "name": "src 基线 40→38（余量变 2，额度被吃掉）⇒ 必须红",
     "old": SRC_BASE,
     "new": "_SRC_SUBPROCESS_BASELINE = 38   # 变异体：余量变小\n",
     "expect": "RED", "must_say": "余量**变小**"},
]
# ⚠️ 2026-10-11 实测后**删除**的无效变异（记在这里是为了不让后人重踩）：
    #   原打算加「M-SB4：基线 36→35（低于实测）⇒ 应红并点名『真回归』」。
    #   实跑发现它红在**旧的 `<=` 断言**（`:756`），永远走不到新加的 `==` 断言
    #   ⇒ 它测的是 `<=` 本来就有的能力，**不构成新锁的证据**。
    #   ⇒ 解析：`<=` 在前、`==` 在后 ⇒
    #       实测 > 基线 ⇒ 先撞 `<=`（真回归路径已覆盖）
    #       实测 < 基线 ⇒ `<=` 放行 ⇒ 落到 `==`（额度被放宽路径 = M-SB2 覆盖）
    #   ⇒ **`==` 断言只负责"额度被放宽"这一个方向**，这是它的设计意图，不是漏洞。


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
            # 🔴 R3：失败信息必须**点名真正的原因**，否则"红"也可能是红在别处。
            #   `must_say` 指定的字样不在失败输出里 ⇒ 记为 WRONG（不算通过）。
            say = m.get("must_say")
            if ok and say:
                if say in out:
                    print(f"      消息> 含「{say}」✓")
                else:
                    ok = False
                    st = "WRONG(消息未点名原因)"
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
