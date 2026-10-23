# -*- coding: utf-8 -*-
"""项 3 变异验证：I 的「第二处假绿」守卫（M-I1 / M-I2 / M-I3）。

  · M-I1 删掉 `test_non_priority_param_does_not_crash`（真正覆盖 else 的那条）
         ⇒ **必须 KILLED**（DSH 的 M-I* 原先 SURVIVED —— 本守卫的存在理由）
  · M-I2 把该测试里传入的参数改成 `"url"`（priority 参数）
         ⇒ **必须 KILLED**（能识别"参数退化成 priority"）
  · M-I3 把该测试函数改名 ⇒ 不得因"找不到名字"而静默通过
         （要么红，要么失败信息说明锚点机制）
"""
from __future__ import annotations

import ast
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
GUARD = "tests/test_defect_i_payload_none_cap.py"
COVER = ROOT / "tests" / "test_ssrf_payload_coverage.py"

# M-I1：把真正覆盖 else 分支的整个测试函数删掉
FN_BLOCK = '''def test_non_priority_param_does_not_crash(ssrf_engine):
    """非 priority 参数 / 无参 走的是 **else 分支** —— 必须同样可用。

    ⚠️ 2026-10-09 补（缺陷 I）：上面那条
    `test_port_payloads_reachable_for_priority_params` 的参数化列表
    `["url", "path", "redirect", "file"]` **全是** priority_params
    ⇒ else 分支**结构上看不见**。
    而 `base.py:567` 的 `min(half, max_count)` 遇到 `max_payloads = None`
    直接 `TypeError` ⇒ 该分支一直在崩，被缺陷 E（异常吞成 `[]`）捂成"健康"。

    ⇒ 本条把 else 分支纳入覆盖，消掉这处假绿。
    """
    lowered = {str(p).lower() for p in ssrf_engine.priority_params}
    non_priority = next(
        (c for c in ("name", "q", "id", "zzz_non_priority") if c.lower() not in lowered),
        None)
    assert non_priority, "找不到非 priority 参数（priority_params 覆盖过广）"

    got = ssrf_engine.get_payloads(non_priority)   # 不得抛 TypeError
    assert got, f"get_payloads({non_priority!r}) 返回空 ⇒ else 分支被整段切掉"

    # 无参也走 else 分支
    assert ssrf_engine.get_payloads(), "get_payloads() 无参返回空"


'''

PRI_BLOCK = '@pytest.mark.parametrize("param", ["url", "path", "redirect", "file"])\ndef test_port_payloads_reachable_for_priority_params(ssrf_engine, param):\n    """端口段必须对每个 priority_param 都可达。\n\n    `get_payloads()` 走 `base.py:553`：param 命中 priority_params 时取\n    `payloads[:max_count]`，否则只取**前一半**（更狠）。\n    ⇒ max_count 小于端口段起始索引时，这条重活最容易被悄悄砍掉。\n    """\n    reachable = {str(item[-1]) for item in ssrf_engine.get_payloads(param)}\n    missing = [d for d in REQUIRED_PORT_PAYLOADS if d not in reachable]\n    assert not missing, (\n        f"param={param!r} 时端口扫描段不可达，缺：{missing}。"\n        f"当前 max_payloads={ssrf_engine.max_payloads!r}"\n        f"（total={len(ssrf_engine.payloads)}）"\n    )\n\n\n'

MUT = [
    {"id": "M-I1", "name": "删掉真正覆盖 else 分支的测试函数",
     "old": FN_BLOCK, "new": "", "expect": "RED"},
    {"id": "M-I2", "name": "把参数退化成 priority（'name' → 'url'）",
     "old": '        (c for c in ("name", "q", "id", "zzz_non_priority") if c.lower() not in lowered),',
     "new": '        (c for c in ("url",) if c.lower() not in lowered),',
     "expect": "RED"},
    {"id": "M-I3", "name": "把该测试函数改名（锚点机制检验）",
     "old": "def test_non_priority_param_does_not_crash(ssrf_engine):",
     "new": "def test_zzz_renamed_probe(ssrf_engine):",
     # ⚠️ 期望 GREEN —— 且这是**更强的结果**，不是漏洞：
     #   判据读的是「函数体内是否出现非 priority 标识符 + 是否调用 get_payloads」，
     #   **完全不依赖函数名** ⇒ 改名后守卫**仍然有效**（覆盖还在，它就该绿）。
     #   任务书原文允许「要么红要么说明锚点机制」⇒ 本条即"说明锚点机制"：
     #   改名**不影响**本守卫的有效性，因为它守的是行为、不是名字。
     "expect": "GREEN",
     "why": "判据不依赖函数名 ⇒ 改名不影响守卫有效性（守行为而非守名字）"},
    {"id": "M-I4", "name": "删掉 **priority** 覆盖段（反向守卫必须红）",
     "old": PRI_BLOCK, "new": "", "expect": "RED"},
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

    orig = COVER.read_text(encoding="utf-8")
    bak = ROOT / "_runtime_cache" / "verify" / "ssrfcover.item3.bak"
    bak.parent.mkdir(parents=True, exist_ok=True)
    bak.write_text(orig, encoding="utf-8")

    results = []
    try:
        for m in MUT:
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
            COVER.write_text(mutated, encoding="utf-8")
            try:
                rc, out = _run()
            finally:
                COVER.write_text(orig, encoding="utf-8")
            red = rc != 0
            expect_red = m["expect"] == "RED"
            ok = (red == expect_red)
            results.append((m["id"], "OK" if ok else "WRONG"))
            print(f"{'[OK]' if ok else '[FAIL]'}  {m['id']} {red and 'RED' or 'GREEN'}  {m['name']}"
                  f"  [期望={m['expect']}]")
            if m.get("why"):
                print(f"      说明: {m['why']}")
            for fl in [ln.strip() for ln in out.splitlines()
                       if ln.startswith(("FAILED", "ERROR"))]:
                print(f"      - {fl}")
            if red:
                for ln in out.splitlines():
                    if ln.strip().startswith("E "):
                        print(f"      断言> {ln.strip()[:200]}")
                        break
            if _run()[0] != 0:
                print(f"[FAIL] 还原后基线不绿（{m['id']}）")
                return 3
    finally:
        COVER.write_text(orig, encoding="utf-8")

    print("\n" + "=" * 68)
    bad = [r for r in results if r[1] != "OK"]
    print(f"符合预期 : {len(results) - len(bad)}/{len(MUT)}")
    print(f"不符预期 : {[r[0] for r in bad]}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())