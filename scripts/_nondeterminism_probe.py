# -*- coding: utf-8 -*-
"""T4-3：量化测试套件的**非确定性**（不再是找单一根因）。

## 目标变更（2026-10-08，DSH 与 WorkBuddy 共识）

原定案实验是"三次跑找污染根因"。但 10-07 已证明：
`test_sast_clone_workspace_scan.py` 整个文件**单独跑 5/5 全绿**，
在全量跑里却红 4条 ⇒ 失败依赖**同进程内更早的测试**。
继续找"哪一个测试污染"成本极高（3777 个测试，组合爆炸）。

⇒ 改为**量化**：同一代码、写入冻结、连跑 N 次，看 failures/errors 的**方差**。
有了方差数字，才能判断"零失败"这个声明有多可信。

## 为什么必须"写入冻结"

本项目有一批**运行时读磁盘的全仓扫描型守卫**：

  * `test_layout_guard::test_no_runtime_cache_or_pycache_in_src`
  * `test_profile_and_recon_budget::TestDocsNoPhantomProfile`
  * `test_tool_wiring_regressions::test_direct_subprocess_calls_do_not_grow`
  * 以及若干 `TestSettingsNoGhost` 的 AST 扫描

它们的结果取决于**测试运行期间磁盘有没有被改**。
⇒ 跑回归期间跑变异脚本/写文档/生成产物，都会让它们读到中间态。
本项目 10-07 的"74 failures"就是这么来的（当时正在边改文件边跑变异）。

## 用法

    python scripts/_nondeterminism_probe.py --runs 3          # 串跑 3 次并比对
    python scripts/_nondeterminism_probe.py --runs 3 --fast   # 只跑可疑文件，快查

⚠️ 本脚本**只跑测试、只读磁盘**，不写任何工作区文件
（junitxml 写`_runtime_cache/verify/`，该目录在归档扫描范围外）。
"""
from __future__ import annotations

import argparse
import datetime
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "_runtime_cache" / "verify" / "nondet"

# 10-07 基线里出现过的、且**单独跑必绿**的可疑文件（合跑时红）
SUSPECT = [
    "tests/test_sast_clone_workspace_scan.py",
    "tests/test_core_imports.py",
    "tests/test_layout_guard.py",
    "tests/test_tool_path_resolution.py",
    "tests/test_tool_wiring_regressions.py",
    "tests/test_profile_and_recon_budget.py",
]


def preflight() -> None:
    """跑之前必须确认工作区是冻结的。"""
    print("=" * 68)
    print("【前置检查】写入冻结确认")
    print("=" * 68)
    out = subprocess.run(["git", "status", "--porcelain", "src/", "tests/", "scripts/", "docs/"],
                         cwd=str(ROOT), capture_output=True, text=True).stdout.strip()
    if out:
        print("⚠️  src/tests/scripts/docs 有未提交改动：")
        for ln in out.splitlines():
            print(f"    {ln}")
        print("   （记录下来即可，不阻断——但需知道本次结果对应的是**混合状态**）")
    else:
        print("✅ src/tests/scripts/docs 全部干净")

    # 是否有 pytest 进程正在跑（上一轮没退干净会互相干扰）
    try:
        r = subprocess.run(["tasklist", "/FI", "IMAGENAME eq python.exe", "/NH"],
                           capture_output=True, text=True, timeout=30).stdout
        n = r.lower().count("python.exe")
        print(f"ℹ️  当前 python.exe 进程数：{n}（>1 可能有并发 pytest 在跑）")
    except Exception:  # noqa: BLE001
        pass
    print()


def run_once(tag: str, fast: bool) -> dict:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    xml = OUT_DIR / f"{tag}_{stamp}.xml"
    targets = SUSPECT if fast else ["tests/"]

    print(f"▶ [{tag}] 跑 {'可疑文件集' if fast else '全量'} → {xml.name}")
    t0 = datetime.datetime.now()
    rc = subprocess.run(
        [sys.executable, "-m", "pytest", *targets, "-q", "--no-header",
         "-p", "no:cacheprovider", f"--junitxml={xml}"],
        cwd=str(ROOT), capture_output=True, text=True,
    )
    dur = (datetime.datetime.now() - t0).total_seconds()
    print(f"  完成，用时 {dur/60:.1f} 分钟")

    if not xml.exists():
        print(f"  ❌ 未生成 xml（rc={rc.returncode}）")
        return {"tag": tag, "tests": 0, "failures": 0, "errors": 0,
                "failing": [], "minutes": round(dur / 60, 1), "xml": str(xml)}

    import xml.etree.ElementTree as ET
    r = ET.parse(xml).getroot()
    suites = r.findall("testsuite") or [r]
    tot = fa = er = 0
    failing = []
    for s in suites:
        tot += int(s.get("tests", 0))
        fa += int(s.get("failures", 0))
        er += int(s.get("errors", 0))
        for tc in s.findall("testcase"):
            if tc.find("failure") is not None or tc.find("error") is not None:
                failing.append(f"{tc.get('classname','?')}::{tc.get('name')}")
    print(f"  tests={tot} failures={fa} errors={er}  ({dur/60:.1f} 分钟)")
    return {"tag": tag, "tests": tot, "failures": fa, "errors": er,
            "failing": failing, "minutes": round(dur / 60, 1), "xml": str(xml)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--fast", action="store_true", help="只跑可疑文件集（快，但不等于全量）")
    args = ap.parse_args()

    rev = subprocess.run(["git", "rev-parse", "--short", "HEAD"],
                         cwd=str(ROOT), capture_output=True, text=True).stdout.strip()
    print(f"\n提交 = {rev}｜ runs={args.runs} | mode={'可疑文件集' if args.fast else '全量'}")
    print("⚠️ 跑期间请勿改动任何文件、勿跑变异脚本 —— 全仓扫描型守卫会读到中间态。\n")

    preflight()

    results = []
    for i in range(1, args.runs + 1):
        results.append(run_once(f"run{i}", args.fast))
        print()

    # ---- 比对 ----
    print("=" * 68)
    print("【方差分析】")
    print("=" * 68)
    f = [r["failures"] for r in results]
    e = [r["errors"] for r in results]
    t = [r["tests"] for r in results]
    print(f"tests    : {t}")
    print(f"failures : {f}")
    print(f"errors   : {e}")

    uniq = {(r["failures"], r["errors"]) for r in results}
    out = OUT_DIR / f"nondet_{datetime.datetime.now():%Y%m%d_%H%M%S}.json"
    out.write_text(json.dumps({
        "commit": rev, "mode": "fast" if args.fast else "full",
        "results": [{k: v for k, v in r.items() if k != "xml"} for r in results],
    }, ensure_ascii=False, indent=2), encoding="utf-8")

    print()
    if len(uniq) == 1:
        print("✅ 三次结果完全一致 ⇒ 该范围内未观察到非确定性")
    else:
        print(f"⚠️  出现 {len(uniq)} 种不同结果 ⇒ **非确定性已量化证实**")
        print("   同一份代码、同一命令 ⇒ 差异只能来自运行环境/测试间状态")
        allf = sorted({x for r in results for x in r["failing"]})
        print(f"   出现过的失败项共 {len(allf)} 条：")
        for x in allf:
            print(f"     - {x}")
    print(f"\n原始数据：{out.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
