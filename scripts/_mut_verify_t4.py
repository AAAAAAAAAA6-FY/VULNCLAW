# -*- coding: utf-8 -*-
"""T4-1 变异验证：确认 tests/test_t4_archive_mark_leak.py 的守卫真的会拦截。

纪律（沿用批次 1/2 的教训）：
  · 变异体必须**真被杀死**（KILLED）；SURVIVED 一律拒收并追根因
  · 锚点必须**唯一**且**命中数为 1**；命中 0 说明锚点失效（heredoc 吞 `\n` 等），
    不能把它误判成「守卫有洞」——本项目已因此连续误判 3 次
  · 还原必须用 `git checkout --` 之外的可靠手段，且还原后**复跑基线守卫**确认全绿
    （批次 2 曾出现「还原变异时把修复代码一并删掉」的事故）

用法：
    python scripts/_mut_verify_t4.py            # 跑全部变异
    python scripts/_mut_verify_t4.py --list     # 只列出变异计划
"""
from __future__ import annotations

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
TARGET = ROOT / "src" / "vulnclaw" / "core" / "utils.py"
GUARD = "tests/test_t4_archive_mark_leak.py"

# --------------------------------------------------------------------------
# 变异清单。anchor 必须在文件中**唯一**出现。
# --------------------------------------------------------------------------
MUTATIONS = [
    {
        "id": "M1",
        "name": "删掉写入端的开关守卫（T4-1 修复本体）",
        "anchor": (
            "        if not settings.http_archive:\n"
            "            return  # 开关关着 ⇒ 不会有任何归档判定来消费它 ⇒ 别写标记\n"
        ),
        "replacement": "",
        "expect": "KILLED",
        "why": "T4-1 的核心。去掉后标记在开关关闭时照写不误，泄漏回来。",
    },
    {
        "id": "M2",
        "name": "把开关判定挪到标记写入**之后**（顺序反转）",
        "anchor": (
            "        if not settings.http_archive:\n"
            "            return  # 开关关着 ⇒ 不会有任何归档判定来消费它 ⇒ 别写标记\n"
            "        _ARCHIVE_CANDIDATE_MARK.set(str(reason or \"marked\")[:120])\n"
        ),
        "replacement": (
            "        _ARCHIVE_CANDIDATE_MARK.set(str(reason or \"marked\")[:120])\n"
            "        if not settings.http_archive:\n"
            "            return  # 开关关着 ⇒ 不会有任何归档判定来消费它 ⇒ 别写标记\n"
        ),
        "expect": "KILLED",
        "why": "判定存在但形同虚设——只查「有没有 if」会假绿，必须查顺序。",
    },
    {
        "id": "M3",
        "name": "写入端守卫改用 full 而非 http_archive（引用错旋钮）",
        "anchor": (
            "        if not settings.http_archive:\n"
            "            return  # 开关关着 ⇒ 不会有任何归档判定来消费它 ⇒ 别写标记\n"
        ),
        "replacement": (
            "        if not settings.http_archive_full:\n"
            "            return  # 变异体：故意引用错旋钮\n"
        ),
        "expect": "KILLED",
        "why": "对应批次 1 的 M2（httpx 门禁张冠李戴）：只查「判了开关」不查「判哪个开关」。",
    },
    {
        "id": "M4",
        "name": "写入端守卫取反（开关开着才不写标记）",
        "anchor": (
            "        if not settings.http_archive:\n"
            "            return  # 开关关着 ⇒ 不会有任何归档判定来消费它 ⇒ 别写标记\n"
        ),
        "replacement": (
            "        if settings.http_archive:\n"
            "            return  # 变异体：语义取反\n"
        ),
        "expect": "KILLED",
        "why": "守卫存在、旋钮名正确、但语义反了——只有行为级断言能抓住。",
    },
    {
        "id": "M5",
        "name": "把消费点挪到开关早退**之前**（顺序契约反向）",
        "anchor": (
            "    if not settings.http_archive:\n"
            "        return\n"
            "    try:\n"
            "        full = bool(settings.http_archive_full)\n"
        ),
        "replacement": (
            "    marked_early = _ARCHIVE_CANDIDATE_MARK.get()\n"
            "    if marked_early is not None:\n"
            "        _ARCHIVE_CANDIDATE_MARK.set(None)\n"
            "    if not settings.http_archive:\n"
            "        return\n"
            "    try:\n"
            "        full = bool(settings.http_archive_full)\n"
        ),
        "expect": "KILLED",
        "why": "缺陷 ① 的另一半：消费点前移会让写入端守卫的必要性消失，"
               "结构守卫必须锁住这个顺序契约。",
    },
]


def _run_guard() -> tuple[int, str]:
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", GUARD, "-q", "--no-header", "-p", "no:cacheprovider"],
        cwd=str(ROOT), capture_output=True, text=True,
    )
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def _list() -> None:
    print("T4-1 变异计划：")
    for m in MUTATIONS:
        print(f"  {m['id']}  {m['name']}  (expect {m['expect']})")
    print(f"\n目标文件：{TARGET.relative_to(ROOT)}")
    print(f"守卫文件：{GUARD}")


def main() -> int:
    if "--list" in sys.argv:
        _list()
        return 0

    # 改动前先确认基线全绿——否则失败无法归因
    code, out = _run_guard()
    if code != 0:
        print("❌ 基线守卫本就不绿，无法做变异归因：")
        print(out[-3000:])
        return 2
    print(f"✅ 基线守卫全绿（{GUARD}）\n")

    original = TARGET.read_text(encoding="utf-8")
    backup = ROOT / "_runtime_cache" / "verify" / "utils.py.t4bak"
    backup.parent.mkdir(parents=True, exist_ok=True)
    backup.write_text(original, encoding="utf-8")

    results = []
    restore_ok = True
    try:
        for m in MUTATIONS:
            anchor = m["anchor"]
            n = original.count(anchor)
            if n != 1:
                print(f"⚠️  {m['id']} 锚点命中 {n} 次（应为 1）⇒ 锚点失效，"
                      f"**不执行**（不能据此判守卫有洞）")
                results.append((m["id"], "ANCHOR_INVALID", m["name"]))
                continue

            mutated = original.replace(anchor, m["replacement"], 1)
            if mutated == original:
                print(f"⚠️  {m['id']} 变异后内容不变 ⇒ 锚点失效，跳过")
                results.append((m["id"], "NO_CHANGE", m["name"]))
                continue

            TARGET.write_text(mutated, encoding="utf-8")
            try:
                rc, out = _run_guard()
            finally:
                TARGET.write_text(original, encoding="utf-8")  # 每条都还原

            if rc == 0:
                status = "SURVIVED"
            else:
                status = "KILLED"
            results.append((m["id"], status, m["name"]))
            first_fail = ""
            for ln in out.splitlines():
                if ln.startswith("FAILED") or ln.startswith("ERROR"):
                    first_fail = ln.strip()
                    break
            print(f"{'✅' if status == 'KILLED' else '❌'}  {m['id']} {status}  {m['name']}")
            if first_fail:
                print(f"      └─ {first_fail}")

            # 每条变异后立刻复跑基线，确认还原干净（防批次 2 那种"还原时连修复一起删"）
            rc2, _ = _run_guard()
            if rc2 != 0:
                print(f"❌ 还原后基线守卫不绿（{m['id']}）⇒ 还原不可靠，中止")
                restore_ok = False
                break
    finally:
        TARGET.write_text(original, encoding="utf-8")

    if not restore_ok:
        return 3
    # 额外用备份交叉核对还原是否逐字节一致
    if TARGET.read_text(encoding="utf-8") != backup.read_text(encoding="utf-8"):
        print("❌ 还原结果与备份不一致，中止")
        return 4

    print("\n" + "=" * 68)
    killed = [r for r in results if r[1] == "KILLED"]
    survived = [r for r in results if r[1] == "SURVIVED"]
    invalid = [r for r in results if r[1] not in ("KILLED", "SURVIVED")]
    print(f"KILLED   : {len(killed)}/{len(MUTATIONS)}")
    print(f"SURVIVED : {len(survived)}  {[r[0] for r in survived]}")
    print(f"锚点失效 : {len(invalid)}  {[r[0] for r in invalid]}")
    if survived:
        print("\n❌ 有变异存活 ⇒ 守卫存在盲区，必须修守卫或换非等价变异，不可接受。")
    return 0 if (not survived and not invalid) else 1


if __name__ == "__main__":
    sys.exit(main())
