# -*- coding: utf-8 -*-
"""「异常必须留下可见信号」守卫的变异验证（M-SW1..M-SW5）。

纪律（沿用）：变异体语法必须合法；打印**全部** FAILED 行；
变异表不得有逐字节相同条目；失败原因必须是被守护的行为。
"""
from __future__ import annotations

import ast
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
GUARD = "tests/test_swallow_visible_signal_guard.py"
DNS = ROOT / "src" / "vulnclaw" / "engines" / "net_tls_dns_engines.py"
NUCLEI = ROOT / "src" / "vulnclaw" / "modules" / "vuln_scanner" / "cve_nuclei.py"
AUDIT = ROOT / "scripts" / "test_coverage_audit.py"

DNS_W1 = ('            logger.warning(f"⚠️ [DNS] {domain} NS 解析失败，区域传送检查跳过: "\n'
          '                           f"{type(e).__name__}: {e}")\n')
DNS_W1_BACK = "            pass  # 变异体：零日志（复原缺陷）\n"
DNS_W2 = ('            logger.warning(f"⚠️ [DNS] {domain} DS 查询失败，DNSSEC 检查跳过（不等于已启用）: "\n'
          '                           f"{type(e).__name__}: {e}")\n')
NUC_W1 = '        logger.warning(f"Arjun 运行异常（fail-closed，未产出任何发现）: {e}")\n'
NUC_W1_BACK = '        logger.debug(f"Arjun 运行异常: {e}")\n'
AUD_BACK = ('        return None\n        print("")\n')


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

    targets = {DNS, NUCLEI, AUDIT}
    baks = {}
    for f in targets:
        b = ROOT / "_runtime_cache" / "verify" / (f.stem + ".swbak")
        b.parent.mkdir(parents=True, exist_ok=True)
        b.write_text(f.read_text(encoding="utf-8"), encoding="utf-8")
        baks[f] = b

    origs = {f: baks[f].read_text(encoding="utf-8") for f in targets}

    MUT = [
        {"id": "M-SW1", "f": DNS, "name": "把 _check_zone_transfer 的 warning 删掉（复原零日志）",
         "old": DNS_W1, "new": DNS_W1_BACK},
        {"id": "M-SW2", "f": DNS, "name": "把 _check_dnssec 的 warning 降级成 debug",
         "old": DNS_W2,
         "new": '            logger.debug(f"[DNS] {domain} DS 查询失败: {e}")\n'},
        {"id": "M-SW3", "f": NUCLEI, "name": "把 run_arjun 的 warning 退回 debug（复原）",
         "old": NUC_W1, "new": NUC_W1_BACK},
        {"id": "M-SW4", "f": NUCLEI, "name": "把 run_nikto 的 warning 退回 debug（复原）",
         "old": '        logger.warning(f"[Nikto] 运行异常（fail-closed，未产出任何发现）: {e}")\n',
         "new": '        logger.debug(f"[Nikto] 运行异常（fail-closed）: {e}")\n'},
        {"id": "M-SW5", "f": AUDIT, "name": "把解析失败的 stderr 可见性删掉（复原）",
         "old": '        print(f"[warn] 解析失败（该常量无法解析，不计入）: "\n'
                '              f"{candidate.name}: {type(exc).__name__}: {exc}",\n'
                '              file=sys.stderr)\n',
         "new": "        pass  # 变异体：静默\n"},
    ]

    results = []
    try:
        for m in MUT:
            f = m["f"]
            orig = origs[f]
            n = orig.count(m["old"])
            if n != 1:
                print(f"[SKIP] {m['id']} 锚点命中 {n} 次（应为 1）")
                results.append((m["id"], "ANCHOR_INVALID"))
                continue
            mutated = orig.replace(m["old"], m["new"], 1)
            if not _valid(mutated):
                print(f"[SKIP] {m['id']} 语法非法 ⇒ 变异无效")
                results.append((m["id"], "INVALID_SYNTAX"))
                continue
            f.write_text(mutated, encoding="utf-8")
            try:
                rc, out = _run()
            finally:
                f.write_text(orig, encoding="utf-8")
            red = rc != 0
            results.append((m["id"], "KILLED" if red else "SURVIVED"))
            print(f"{'[OK]' if red else '[FAIL]'}  {m['id']} "
                  f"{'KILLED' if red else 'SURVIVED'}  {m['name']}")
            for fl in [ln.strip() for ln in out.splitlines()
                       if ln.startswith(("FAILED", "ERROR"))]:
                print(f"      - {fl}")
            if red:
                for ln in out.splitlines():
                    if ln.strip().startswith("E ") and "Error" in ln:
                        print(f"      断言> {ln.strip()[:180]}")
                        break
            if _run()[0] != 0:
                print(f"[FAIL] 还原后基线不绿（{m['id']}）")
                return 3
    finally:
        for f in targets:
            f.write_text(origs[f], encoding="utf-8")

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