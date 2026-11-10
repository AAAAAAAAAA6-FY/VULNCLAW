#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Release gate — 90 分钟计划验收判据的可重复执行门禁。

全部证据来自落盘工件（不重跑测试）：
  1. 全量测试日志  j_full_v3x.log  : EXIT=0 或零 FAILED/ERROR 行
  2. benchmark     bench_v3x.log   : TP/FP/FN/TN 达标且 MATCHES_DECLARED
  3. 负向对照      test_negative_controls.py: MIN_CASES >= --min-cases
  4. coverage      coverage.json   : 存在、complete 字段与 gaps 计数
  5. 工作树        git status --porcelain 非 thirdparty 部分为空

任一项 FAIL ⇒ 最终 RELEASE_GATE: NO-GO，退出码 1；全部 PASS ⇒ GO，退出码 0。
thirdparty/ 变更豁免（AGENTS.md：gitignore 目录，不提交）。
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys
from dataclasses import dataclass, field

ROOT = pathlib.Path(__file__).resolve().parent.parent

DEFAULT_LOG_DIR = ROOT / "_runtime_cache" / "tmp"
DEFAULT_COVERAGE = ROOT / "_runtime_cache" / "reports" / "coverage.json"
DEFAULT_NEG_SRC = ROOT / "tests" / "test_negative_controls.py"
DEFAULT_MIN_CASES = 48

# bench 达标线：TP=391 FP=0 FN<=0 TN=186
# 2026-11-05（oracle 适配层收官）：11 组 oracle_covered 引擎接入 benchmark 后
# TP 368→391、FN 25→0、FP 0、TN 189→186、SKIP 6（stored_tracker 2 条 +
# llm_agent_injection 1 条 + 其它危险度闸门）。FP 归零是硬要求，FN 上限设 0。
BENCH_TP, BENCH_FP, BENCH_FN_MAX, BENCH_TN = 391, 0, 0, 186

# bench 引擎行 / 合计行（与 _runtime_cache/tmp/sum_bench.py 的 ROW_RE 口径一致：
# 5 个整数列 + 2 个百分比列；名字列非 ASCII 即视为 declared 行——真实日志中
# 「合计」以 GBK 字节混入 UTF-16/UTF-8 文件，字面匹配不可靠）。
ROW_RE = re.compile(
    r"^(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+[\d.]+%\s+[\d.]+%\s*$"
)
DECL_NAMES = {"合计", "TOTAL", "total", "总和"}
# bench 表头列序（bench_v32.log:7211 实测）：引擎 TP FN FP TN SKIP 检出率 误报率
BENCH_COL_TP, BENCH_COL_FN, BENCH_COL_FP, BENCH_COL_TN, BENCH_COL_SKIP = range(5)

# j_full 日志：EXIT 标记行（权威口径之一）
EXIT_RE = re.compile(r"^\s*EXIT\s*=\s*(\d+)\s*$")
# j_full 日志：逐条 FAILED/ERROR 行（权威口径之一）
FAILED_LINE_RE = re.compile(r"^FAILED\b")
ERROR_LINE_RE = re.compile(r"^ERROR\b")
# j_full 日志：可选的 pytest 汇总行（如 "N passed, M skipped in Xs"）；
# 本项目 v33 实测无此行，仅作展示用，不参与判定。
SUMMARY_RE = re.compile(
    r"(\d+)\s+passed"
    r"(?:.*?(\d+)\s+failed)?"
    r"(?:.*?(\d+)\s+skipped)?"
    r"(?:.*?(\d+)\s+xfailed)?"
    r"(?:.*?(\d+)\s+xpassed)?"
    r"(?:.*?\bin\s+[\d.]+s)?"
)
# MIN_CASES 常量（tests/test_negative_controls.py）
MIN_CASES_RE = re.compile(r"^MIN_CASES\s*=\s*(\d+)\s*(?:#.*)?$", re.M)


@dataclass
class CheckResult:
    name: str
    passed: bool
    detail: str
    lines: list[str] = field(default_factory=list)


# ---------------------------------------------------------------- 读取辅助
def read_text_any(path: pathlib.Path) -> str:
    """BOM 嗅探 + 回落的容错读取（项目日志有 UTF-16-LE/GBK 混排）。"""
    raw = pathlib.Path(path).read_bytes()
    if raw.startswith(b"\xff\xfe"):
        return raw.decode("utf-16-le", errors="replace")
    if raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16-be", errors="replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp936", errors="replace")


def pick_log(log_dir: pathlib.Path, stem: str) -> pathlib.Path | None:
    """stem='j_full' → j_full_v34.log 优先于 j_full_v33.log …；无则 None。"""
    cands = sorted(
        log_dir.glob(f"{stem}_v*.log"),
        key=lambda p: int(re.search(r"_v(\d+)$", p.stem).group(1)) if re.search(r"_v(\d+)$", p.stem) else 0,
        reverse=True,
    )
    return cands[0] if cands else None


# ------------------------------------------------ 判据① 全量测试日志
def parse_jfull(text: str) -> dict:
    lines = text.splitlines()
    exit_codes = [int(m.group(1)) for ln in lines if (m := EXIT_RE.match(ln))]
    failed_lines = [ln for ln in lines if FAILED_LINE_RE.match(ln)]
    error_lines = [ln for ln in lines if ERROR_LINE_RE.match(ln)]
    sm = SUMMARY_RE.search(text)
    counts = {
        "passed": sm.group(1) if sm else None,
        "failed": (sm.group(2) if sm and sm.group(2) else None) or str(len(failed_lines)),
        "skipped": sm.group(3) if sm else None,
        "xfailed": sm.group(4) if sm else None,
        "xpassed": sm.group(5) if sm else None,
    }
    # 权威口径：EXIT 行存在 → EXIT==0；否则 → 零 FAILED/ERROR 行
    if exit_codes:
        ok = exit_codes[-1] == 0
        basis = f"EXIT={exit_codes[-1]}"
    else:
        ok = not failed_lines and not error_lines
        basis = "no EXIT line → zero FAILED/ERROR lines"
    return {
        "ok": ok,
        "basis": basis,
        "exit_codes": exit_codes,
        "failed_count": len(failed_lines),
        "error_count": len(error_lines),
        "failed_lines": failed_lines[:5],
        "error_lines": error_lines[:5],
        "counts": counts,
    }


# ------------------------------------------------ 判据② benchmark
def parse_bench(text: str) -> dict:
    sums = [0, 0, 0, 0, 0]
    groups = 0
    declared = None
    for ln in text.splitlines():
        bare = ln.replace("\ufeff", "").rstrip()
        m = ROW_RE.match(bare)
        if not m:
            continue
        name = m.group(1)
        vals = [int(m.group(i)) for i in range(2, 7)]
        if name in DECL_NAMES or any(ord(c) > 127 for c in name):
            declared = vals
        else:
            for i in range(5):
                sums[i] += vals[i]
            groups += 1
    matches_declared = declared is not None and sums == declared
    # 列序依据 bench 表头（bench_v32.log:7211）: 引擎 TP FN FP TN SKIP
    tp = sums[BENCH_COL_TP]
    fn = sums[BENCH_COL_FN]
    fp = sums[BENCH_COL_FP]
    tn = sums[BENCH_COL_TN]
    skip = sums[BENCH_COL_SKIP]
    ok = (
        matches_declared
        and tp == BENCH_TP
        and fp == BENCH_FP
        and fn <= BENCH_FN_MAX
        and tn == BENCH_TN
    )
    detail = (
        f"TP={tp} FP={fp} FN={fn} TN={tn} SKIP={skip} "
        f"(目标 TP={BENCH_TP} FP={BENCH_FP} FN<={BENCH_FN_MAX} TN={BENCH_TN}) "
        f"groups={groups} declared={declared} MATCHES_DECLARED={matches_declared}"
    )
    return {"ok": ok, "detail": detail}


# ------------------------------------------------ 判据③ 负向对照 MIN_CASES
def parse_min_cases(text: str) -> int | None:
    m = MIN_CASES_RE.search(text)
    return int(m.group(1)) if m else None


# ------------------------------------------------ 判据④ coverage.json
def parse_coverage(path: pathlib.Path) -> dict:
    data = json.loads(read_text_any(path))
    complete = data.get("complete")
    gaps = data.get("gaps")
    gaps_n = len(gaps) if isinstance(gaps, list) else int(gaps or 0)
    return {"ok": complete is True, "complete": complete, "gaps": gaps_n, "raw": data}


# ------------------------------------------------ 判据⑤ 工作树
def git_porcelain(root: pathlib.Path) -> list[str]:
    out = subprocess.run(
        ["git", "status", "--porcelain"],
        cwd=str(root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    lines = [ln for ln in out.stdout.splitlines() if ln.strip()]
    return lines


def gate_worktree(lines: list[str]) -> tuple[bool, list[str]]:
    dirty = [ln for ln in lines if not ln.lstrip().split(maxsplit=1)[-1].startswith("thirdparty/")]
    return (not dirty, dirty)


# ---------------------------------------------------------------- 主流程
def run_gate(
    log_dir: pathlib.Path,
    coverage_path: pathlib.Path,
    neg_src: pathlib.Path,
    min_cases: int,
    strict: bool,
) -> tuple[list[CheckResult], bool]:
    results: list[CheckResult] = []

    # ① 全量测试
    jfull = pick_log(log_dir, "j_full")
    if jfull is None:
        results.append(CheckResult(
            "1. 全量测试日志", False, f"未找到 {log_dir}/j_full_v*.log"))
    else:
        d = parse_jfull(read_text_any(jfull))
        det = (
            f"{jfull.name}: {d['basis']}; "
            f"FAILED行={d['failed_count']} ERROR行={d['error_count']} "
            f"计数(正则展示): {d['counts']}"
        )
        results.append(CheckResult("1. 全量测试日志", d["ok"], det, d["failed_lines"] + d["error_lines"]))

    # ② benchmark
    bench = pick_log(log_dir, "bench")
    if bench is None:
        results.append(CheckResult(
            "2. benchmark", False, f"未找到 {log_dir}/bench_v*.log"))
    else:
        d = parse_bench(read_text_any(bench))
        results.append(CheckResult("2. benchmark", d["ok"], f"{bench.name}: {d['detail']}"))

    # ③ 负向对照 MIN_CASES
    if not neg_src.exists():
        results.append(CheckResult(
            "3. 负向对照 MIN_CASES", False, f"源码不存在: {neg_src}"))
    else:
        mc = parse_min_cases(read_text_any(neg_src))
        if mc is None:
            results.append(CheckResult(
                "3. 负向对照 MIN_CASES", False, f"{neg_src.name} 中未找到 MIN_CASES 常量"))
        else:
            ok = mc >= min_cases
            results.append(CheckResult(
                "3. 负向对照 MIN_CASES", ok, f"MIN_CASES={mc} (门槛 >={min_cases})"))

    # ④ coverage
    if not coverage_path.exists():
        results.append(CheckResult(
            "4. coverage", False, f"文件不存在: {coverage_path}"))
    else:
        try:
            d = parse_coverage(coverage_path)
            ok = d["ok"] and not (strict and d["gaps"] > 0)
            note = " [strict: gaps>0 ⇒ FAIL]" if strict and d["gaps"] > 0 else ""
            results.append(CheckResult(
                "4. coverage", ok,
                f"complete={d['complete']} gaps={d['gaps']}{note}"))
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            results.append(CheckResult("4. coverage", False, f"解析失败: {e}"))

    # ⑤ 工作树
    try:
        lines = git_porcelain(ROOT)
        ok, dirty = gate_worktree(lines)
        thirdparty = len(lines) - len(dirty)
        det = (
            f"非 thirdparty 变更 {len(dirty)} 条"
            + (f": {'; '.join(dirty[:5])}" if dirty else "")
            + f" (thirdparty 豁免 {thirdparty} 条)"
        )
        results.append(CheckResult("5. 工作树状态", ok, det, dirty))
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        results.append(CheckResult("5. 工作树状态", False, f"git 执行失败: {e}"))

    overall = all(r.passed for r in results)
    return results, overall


def main(argv: list[str] | None = None) -> int:
    # Windows 管道/重定向下 stdout 默认 GBK，输出含中文与「合计」会炸——强制 UTF-8。
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description="Release gate: 落盘工件验收门禁")
    ap.add_argument("--log-dir", type=pathlib.Path, default=DEFAULT_LOG_DIR,
                    help=f"j_full_v*.log / bench_v*.log 所在目录 (默认 {DEFAULT_LOG_DIR})")
    ap.add_argument("--coverage", type=pathlib.Path, default=DEFAULT_COVERAGE,
                    help=f"coverage.json 路径 (默认 {DEFAULT_COVERAGE})")
    ap.add_argument("--neg-src", type=pathlib.Path, default=DEFAULT_NEG_SRC,
                    help="负向对照源码路径 (默认 tests/test_negative_controls.py)")
    ap.add_argument("--min-cases", type=int, default=DEFAULT_MIN_CASES,
                    help=f"MIN_CASES 门槛 (默认 {DEFAULT_MIN_CASES})")
    ap.add_argument("--strict", action="store_true",
                    help="coverage gaps>0 也判 FAIL（默认仅展示）")
    args = ap.parse_args(argv)

    results, overall = run_gate(
        args.log_dir, args.coverage, args.neg_src, args.min_cases, args.strict)

    w = max(len(r.name) for r in results)
    print("=" * 72)
    print("RELEASE GATE — 逐项判定")
    print("=" * 72)
    for r in results:
        mark = "PASS" if r.passed else "FAIL"
        print(f"[{mark}] {r.name:<{w}}  {r.detail}")
        for extra in r.lines[:10]:
            print(f"         · {extra}")
        if len(r.lines) > 10:
            print(f"         · … 共 {len(r.lines)} 条")
    print("=" * 72)
    verdict = "GO" if overall else "NO-GO"
    print(f"RELEASE_GATE: {verdict}")
    return 0 if overall else 1


if __name__ == "__main__":
    sys.exit(main())
