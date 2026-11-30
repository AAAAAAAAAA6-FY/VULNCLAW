# -*- coding: utf-8 -*-
"""缺陷 B 变异验证：确认 test_defect_b_dedup_key_guard.py 真能拦住回退。

纪律：SURVIVED 一律拒收；锚点命中数必须 == 1；每条变异后复跑基线。
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
EXEC = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "phases" / "phases_executor.py"
ORCH = ROOT / "src" / "vulnclaw" / "ai" / "orchestration" / "orchestrator.py"
GUARD = "tests/test_defect_b_dedup_key_guard.py"

# M5：把一处预过滤键改回二元组字面量（复现原缺陷形态）
M5_OLD = ("                if self._dedup_key(r) not in self._seen_ut:\n"
          "                    # S2.1: 全局扫描路径同样标注链信息（端到端实测：多数 finding 来自该路径）\n")
M5_NEW = ("                if (str(r.get('url', '')), str(r.get('type', ''))) not in self._seen_ut:\n"
          "                    # S2.1: 全局扫描路径同样标注链信息（端到端实测：多数 finding 来自该路径）\n")

# M6：把 _add_finding 的四元组改成二元组（正规策略退化）
M6_OLD = "        key = finding_dedup_key(finding)\n"
M6_NEW = ('        key = (str(finding.get("url", "") or ""),\n'
          '               str(finding.get("type", "") or ""))\n')

# M7：让 _norm_evidence 恒等（证据判定失效 ⇒ 全部合并）
M7_OLD = '    s = re.sub(r"[0-9a-f]{12,}", "<hex>", s)\n'
M7_NEW = "    # 变异体：证据归一恒等（动态 token 不再抹平）\n"

# M8：只改 8 处中的 1 处 ⇒ 已有 1 处是字面量（与 M5 同形态，此处验证"漏改"能被计数抓到）
M8_OLD = ("            if self._dedup_key(r) not in self._seen_ut:\n"
          "                self._add_finding(r)\n"
          "                self._business_findings += 1\n")
M8_NEW = ("            if (str(r.get('url', '')), str(r.get('type', ''))) not in self._seen_ut:\n"
          "                self._add_finding(r)\n"
          "                self._business_findings += 1\n")

MUT = [
    {"id": "M5", "file": EXEC, "old": M5_OLD, "new": M5_NEW,
     "name": "预过滤键改回 (url,type) 二元组"},
    {"id": "M6", "file": ORCH, "old": M6_OLD, "new": M6_NEW,
     "name": "_add_finding 的四元组改成二元组"},
    {"id": "M7", "file": ORCH, "old": M7_OLD, "new": M7_NEW,
     "name": "_norm_evidence 恒等（证据判定失效⇒全部合并）"},
    {"id": "M8", "file": EXEC, "old": M8_OLD, "new": M8_NEW,
     "name": "只改 8 处中的 1 处（漏改 ⇒ 半个守卫）"},
]


def _is_syntactically_valid(src: str) -> bool:
    """变异体语法是否仍合法 —— 语法坏掉的变异不算有效证据。

    KILLED 必须来自「语义判定失败」，不是「解析失败」。
    """
    import ast
    try:
        ast.parse(src)
        return True
    except SyntaxError as se:
        print(f"      [语法错误] {se.msg} @ line {se.lineno}")
        return False


def _run() -> tuple[int, str]:
    # ⚠️ 2026-10-09 修（DSH 在默认环境下实测崩）：`text=True` 在 Windows 上
    #   默认按 GBK 解码，pytest 输出含非 GBK 字符 ⇒ UnicodeDecodeError。
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    p = subprocess.run([sys.executable, "-m", "pytest", GUARD, "-q", "--no-header",
                        "-p", "no:cacheprovider"], cwd=str(ROOT),
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace", env=env)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def main() -> int:
    if "--list" in sys.argv:
        for m in MUT:
            print(f"  {m['id']}  {m['name']}")
        return 0

    code, out = _run()
    if code != 0:
        print("[FAIL] 基线不绿，无法归因：")
        print(out[-2000:])
        return 2
    print("[OK] 基线全绿\n")

    backups = {}
    for f in (EXEC, ORCH):
        b = ROOT / "_runtime_cache" / "verify" / (f.stem + ".bbak")
        b.parent.mkdir(parents=True, exist_ok=True)
        b.write_text(f.read_text(encoding="utf-8"), encoding="utf-8")
        backups[f] = b

    results = []
    try:
        for m in MUT:
            f = m["file"]
            orig = backups[f].read_text(encoding="utf-8")
            if orig.count(m["old"]) != 1:
                print(f"[SKIP] {m['id']} 锚点命中 {orig.count(m['old'])} 次（应为 1）⇒ 锚点失效，不执行")
                results.append((m["id"], "ANCHOR_INVALID"))
                continue
            mutated = orig.replace(m["old"], m["new"], 1)
            if not _is_syntactically_valid(mutated):
                print(f"[SKIP] {m['id']} 变异体语法非法 ⇒ 变异无效，不计入 KILLED")
                results.append((m["id"], "INVALID_SYNTAX"))
                continue
            f.write_text(mutated, encoding="utf-8")
            try:
                rc, out = _run()
            finally:
                f.write_text(orig, encoding="utf-8")
            status = "KILLED" if rc != 0 else "SURVIVED"
            results.append((m["id"], status))
            # ⚠️ 2026-10-09 修：打印**全部** FAILED 行（原只取第一个，会掩盖
            #   "到底是哪几条守卫抓到"，让变异报告失真）
            failed_lines = [ln.strip() for ln in out.splitlines()
                            if ln.startswith(("FAILED", "ERROR"))]
            print(f"{'[OK]' if status == 'KILLED' else '[FAIL]'}  {m['id']} {status}  {m['name']}")
            for fl in failed_lines:
                print(f"      - {fl}")
            if not failed_lines and rc != 0:
                print("      (无 FAILED 行但退出码非 0 —— 可能是收集/内部错误，需人工看)")
            rc2, _ = _run()
            if rc2 != 0:
                print(f"[FAIL] 还原后基线不绿（{m['id']}）⇒ 中止")
                return 3
    finally:
        for f, b in backups.items():
            f.write_text(b.read_text(encoding="utf-8"), encoding="utf-8")
        for f, b in backups.items():
            if f.read_text(encoding="utf-8") != b.read_text(encoding="utf-8"):
                print(f"[FAIL] {f.name} 还原不一致，中止")
                return 4

    print("\n" + "=" * 68)
    surv = [r for r in results if r[1] != "KILLED"]
    print(f"KILLED    : {len(results) - len(surv)}/{len(MUT)}")
    print(f"非 KILLED : {[r[0] for r in surv]}")
    if surv:
        print("\n[FAIL] 有变异未被杀死 ⇒ 守卫有盲区，不可提交。")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
