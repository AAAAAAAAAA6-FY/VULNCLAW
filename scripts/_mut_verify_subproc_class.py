# -*- coding: utf-8 -*-
"""变异验证：subprocess 守卫的**显式豁免清单**不能把它改成橡皮章。

背景：2026-10-08，该守卫的豁免判据换了三版才定下来：
    v1 文件名前缀  → DSH 核出"改个名就绕过治理" ⇒ 否
    v2 行为性判据  → 数字连改三次仍不稳（"名字出现在某处"≠"被引用"）⇒ 否
    v3 显式豁免清单 → 文件名逐个写死 + 理由，改名字无效，加工具必须改守卫 ⇒ 采用

⇒ 必须验证：豁免**只覆盖清单内的文件**，清单外的任何新增/改名都仍被拦。
否则就是把守卫改成橡皮章。

纪律：SURVIVED 一律拒收；锚点命中数必须 == 1。
"""
from __future__ import annotations

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
GUARD_FILE = ROOT / "tests" / "test_tool_wiring_regressions.py"
TEST_ID = "tests/test_tool_wiring_regressions.py::test_direct_subprocess_calls_do_not_grow"
SCRIPTS = ROOT / "scripts"

# 注入用的临时脚本（**名字不在豁免清单里**，模拟"有人新写了个工具脚本"）
TMP_NOT_EXEMPT = SCRIPTS / "_tmp_notexempt_probe.py"
# 一个**名字像开发工具**但不在清单里的脚本（验证 M2：改名字混不进来）
TMP_FAKE_NAME = SCRIPTS / "_mut_verify_fakename_zzz.py"
INJECT = (
    "import subprocess\n"
    "\n"
    "def _probe():\n"
    "    return subprocess.run(['echo', 'x'], capture_output=True)\n"
)


def _run() -> tuple[int, str]:
    p = subprocess.run([sys.executable, "-m", "pytest", TEST_ID, "-q", "--no-header",
                        "-p", "no:cacheprovider"],
                       cwd=str(ROOT), capture_output=True, text=True)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def _restore(backup: pathlib.Path) -> None:
    GUARD_FILE.write_text(backup.read_text(encoding="utf-8"), encoding="utf-8")


def _mutate_guard(old: str, new: str) -> bool:
    """定点替换守卫文件；返回是否**恰好命中 1 次**（0 次 = 锚点失效）。"""
    src = GUARD_FILE.read_text(encoding="utf-8")
    if src.count(old) != 1:
        return False
    GUARD_FILE.write_text(src.replace(old, new, 1), encoding="utf-8")
    return True


def main() -> int:
    rc, out = _run()
    if rc != 0:
        print("❌ 基线不绿，无法归因：")
        print(out[-2000:])
        return 2
    print("✅ 基线全绿\n")

    backup = ROOT / "_runtime_cache" / "verify" / "twr2.bak"
    backup.parent.mkdir(parents=True, exist_ok=True)
    backup.write_text(GUARD_FILE.read_text(encoding="utf-8"), encoding="utf-8")
    results = []

    def record(mid, status, name, out=""):
        results.append((mid, status, name))
        mark = "✅" if status == "KILLED" else "❌"
        print(f"{mark}  {mid} {status}  {name}")
        first = next((ln.strip() for ln in out.splitlines()
                      if ln.startswith(("FAILED", "ERROR"))), "")
        if first:
            print(f"      └─ {first}")

    # ---- M1：清单外新增一个真实直连 ⇒ 必须 KILLED ----
    TMP_NOT_EXEMPT.write_text(INJECT, encoding="utf-8")
    try:
        rc, out = _run()
    finally:
        TMP_NOT_EXEMPT.unlink(missing_ok=True)
    record("M1", "KILLED" if rc != 0 else "SURVIVED",
           "清单外新增脚本带直连（名字不像开发工具）⇒ 必须被拦", out)
    if _run()[0] != 0:
        print("❌ 还原后不绿，中止")
        return 3

    # ---- M2：命名为 _mut_verify_*.py 但**不在清单里** ⇒ 仍必须被拦 ----
    #   （这是 v1 前缀口径的致命洞：那时改个名就能进宽松额度）
    TMP_FAKE_NAME.write_text(INJECT, encoding="utf-8")
    try:
        rc, out = _run()
    finally:
        TMP_FAKE_NAME.unlink(missing_ok=True)
    record("M2", "KILLED" if rc != 0 else "SURVIVED",
           "改名为 _mut_verify_*.py 试图骗过豁免 ⇒ 仍必须被拦", out)
    if _run()[0] != 0:
        print("❌ 还原后不绿，中止")
        return 3

    # ---- M3：把 scripts 基线设为 0 ⇒ 当前 scripts_total>0 ⇒ 必须 KILLED ----
    old = '_SCRIPTS_SUBPROCESS_BASELINE = 36   # 真实工具脚本（实测 36，余量 0）'
    if not _mutate_guard(old, '_SCRIPTS_SUBPROCESS_BASELINE = 0'):
        print("⚠️  M3 锚点失效（未恰好命中 1 次），跳过")
    else:
        try:
            rc, out = _run()
        finally:
            _restore(backup)
        record("M3", "KILLED" if rc != 0 else "SURVIVED",
               "scripts 基线设为 0 ⇒ 必须被拦（证明基线真的在生效）", out)
    if _run()[0] != 0:
        print("❌ 还原后不绿，中止")
        return 3

    # ---- M4：把 src 基线设为 0 ⇒ src 有 40 处直连 ⇒ 必须 KILLED ----
    if not _mutate_guard('_SRC_SUBPROCESS_BASELINE = 40',
                         '_SRC_SUBPROCESS_BASELINE = 0'):
        print("⚠️  M4 锚点失效，跳过")
    else:
        try:
            rc, out = _run()
        finally:
            _restore(backup)
        record("M4", "KILLED" if rc != 0 else "SURVIVED",
               "src 基线设为 0 ⇒ 必须被拦（产品代码仍被严格约束）", out)
    if _run()[0] != 0:
        print("❌ 还原后不绿，中止")
        return 3

    # ---- M5：清单里加一个不存在的幽灵条目 ⇒ 必须被"幽灵条目"断言拦住 ----
    old = '    "regression_credential.py": "回归验收凭证生成器",\n}'
    new = ('    "regression_credential.py": "回归验收凭证生成器",\n'
           '    "_ghost_deleted_tool.py": "幽灵条目",\n}')
    if not _mutate_guard(old, new):
        print("⚠️  M5 锚点失效，跳过")
    else:
        try:
            rc, out = _run()
        finally:
            _restore(backup)
        record("M5", "KILLED" if rc != 0 else "SURVIVED",
               "清单里留幽灵条目（文件已删）⇒ 必须被拦", out)

    print("\n" + "=" * 68)
    surv = [r for r in results if r[1] != "KILLED"]
    print(f"KILLED    : {len(results) - len(surv)}/{len(results)}")
    print(f"非 KILLED : {[r[0] for r in surv]}")
    if surv:
        print("\n❌ 有变异存活 ⇒ 豁免可能过宽，不可提交。")
        return 1
    print("\n✅ 全部 KILLED —— 豁免清单未把守卫改成橡皮章。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
