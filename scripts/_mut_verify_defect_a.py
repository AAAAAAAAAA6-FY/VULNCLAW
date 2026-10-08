# -*- coding: utf-8 -*-
"""缺陷 A 变异验证：确认 test_defect_a_mark_done_timing.py 真能拦住回退。

纪律：SURVIVED 一律拒收并追根因；锚点命中数必须 == 1；
每条变异后立刻复跑基线确认还原干净。
"""
from __future__ import annotations

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
EXEC = ROOT / "src" / "vulnclaw" / "ai" / "v100" / "phases" / "phases_executor.py"
GUARD = "tests/test_defect_a_mark_done_timing.py"

# ---- 变异锚点（必须唯一命中）----
A1_AFTER = (
    "            results = await engine.scan(target, self.session, endpoints=_global_scan_endpoints(self))\n"
    "        # 引擎**成功返回**后才记完成（失败会走下面的 except，不写 checkpoint ⇒ 下轮可重试）\n"
    "        if _cp is not None:\n"
    "            try:\n"
    "                _cp.mark_task_done(engine_name, target, \"\")\n"
)
A1_BEFORE = (
    "        self._incremental_scanned.add(_gkey)\n"
    "        if _cp is not None:\n"
    "            try:\n"
    "                _cp.mark_task_done(engine_name, target, \"\")\n"
)

A2_AFTER = (
    "        # 引擎**成功返回**后才记完成（超时/异常走下面 except，不写 checkpoint ⇒ 下轮可重试）\n"
    "        if _cp2 is not None:\n"
    "            try:\n"
    "                _cp2.mark_task_done(engine_name, target, param)\n"
)
A2_BEFORE = (
    "            _cp2 = getattr(self, \"_checkpoint\", None)\n"
    "        else:\n"
    "            _cp2 = None\n"
    "        _early = _cp2\n"
)

MUTATIONS = [
    {"id": "M1", "name": "调用点 1：mark_task_done 移回 await 之前（复原缺陷）",
     "kind": "swap"},
    {"id": "M2", "name": "删掉「仅成功才记」的条件（任何路径都记）",
     "kind": "drop_guard"},
    {"id": "M3", "name": "只改调用点 1、调用点 2 保持错误位置（半个守卫）",
     "kind": "half"},
    {"id": "M4", "name": "让引擎异常被 except: pass 吞掉（模拟静默空转）",
     "kind": "swallow"},
]


def _run() -> tuple[int, str]:
    p = subprocess.run([sys.executable, "-m", "pytest", GUARD, "-q", "--no-header",
                        "-p", "no:cacheprovider"], cwd=str(ROOT),
                       capture_output=True, text=True)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def _count(src: str, sub: str) -> int:
    return src.count(sub)


def _mutate_m1(src: str) -> str | None:
    """把调用点 1 的 mark 移回 await 之前。"""
    if _count(src, A1_AFTER) != 1:
        return None
    return src.replace(A1_AFTER, A1_BEFORE, 1)


def _mutate_m2(src: str) -> str | None:
    """删掉「仅成功才记」的条件：把 `if _cp is not None` 改成恒真。"""
    old = "        if _cp is not None:\n            try:\n                _cp.mark_task_done(engine_name, target, \"\")\n"
    new = "        if True:\n            try:\n                _cp.mark_task_done(engine_name, target, \"\")\n"
    if _count(src, old) != 1:
        return None
    return src.replace(old, new, 1)


def _mutate_m3(src: str) -> str | None:
    """只把调用点 1 移回去（调用点 2 保持正确的 await 之后位置）⇒ 半个守卫。"""
    if _count(src, A1_AFTER) != 1:
        return None
    return src.replace(A1_AFTER, A1_BEFORE, 1)


def _mutate_m4(src: str) -> str | None:
    """把 except 分支里的 warning 换成 pass（静默空转）。"""
    old = '        logger.warning(f"全局扫描 {engine_name} 失败: {e}")\n'
    new = "        pass  # 变异体：静默吞掉\n"
    if _count(src, old) != 1:
        return None
    return src.replace(old, new, 1)


_KINDS = {"M1": _mutate_m1, "M2": _mutate_m2, "M3": _mutate_m3, "M4": _mutate_m4}


def main() -> int:
    if "--list" in sys.argv:
        for m in MUTATIONS:
            print(f"  {m['id']}  {m['name']}")
        return 0

    code, out = _run()
    if code != 0:
        print("❌ 基线不绿，无法归因：")
        print(out[-2000:])
        return 2
    print("✅ 基线全绿\n")

    original = EXEC.read_text(encoding="utf-8")
    backup = ROOT / "_runtime_cache" / "verify" / "executor_A.bak"
    backup.parent.mkdir(parents=True, exist_ok=True)
    backup.write_text(original, encoding="utf-8")

    results = []
    try:
        for m in MUTATIONS:
            mutated = _KINDS[m["id"]](original)
            if mutated is None:
                print(f"⚠️  {m['id']} 锚点未唯一命中 ⇒ 锚点失效，**不执行**"
                      f"（不能据此判守卫有洞）")
                results.append((m["id"], "ANCHOR_INVALID"))
                continue
            if mutated == original:
                print(f"⚠️  {m['id']} 变异后内容不变 ⇒ 跳过")
                results.append((m["id"], "NO_CHANGE"))
                continue
            EXEC.write_text(mutated, encoding="utf-8")
            try:
                rc, out = _run()
            finally:
                EXEC.write_text(original, encoding="utf-8")
            status = "KILLED" if rc != 0 else "SURVIVED"
            results.append((m["id"], status))
            first = next((ln.strip() for ln in out.splitlines()
                          if ln.startswith(("FAILED", "ERROR"))), "")
            print(f"{'✅' if status == 'KILLED' else '❌'}  {m['id']} {status}  {m['name']}")
            if first:
                print(f"      └─ {first}")
            rc2, _ = _run()
            if rc2 != 0:
                print(f"❌ 还原后基线不绿（{m['id']}）⇒ 中止")
                return 3
    finally:
        EXEC.write_text(original, encoding="utf-8")
        if EXEC.read_text(encoding="utf-8") != backup.read_text(encoding="utf-8"):
            print("❌ 还原结果与备份不一致，中止")
            return 4

    print("\n" + "=" * 68)
    surv = [r for r in results if r[1] != "KILLED"]
    print(f"KILLED    : {len(results) - len(surv)}/{len(MUTATIONS)}")
    print(f"非 KILLED : {[r[0] for r in surv]}")
    if surv:
        print("\n❌ 有变异未被杀死 ⇒ 守卫有盲区，不可提交。")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
