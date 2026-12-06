# -*- coding: utf-8 -*-
"""scripts/three_arm_stats.py —— 三臂对照统计显著性（P5 路线图验收补充）

输入：一个或多个 three_arm_eval.py 产出的 json（--json PATH 可多次），
端点级配对（以 endpoint 字符串为键合并多次运行的同臂结果）。

方法（stdlib 实现，零新依赖）：
  1. Mann-Whitney U：A/B/C 两两比较端点 confirmed(1/0) 序列，
     正态近似 p 值（n<8 时给出精确枚举 p）。
  2. McNemar 配对检验：同端点跨臂 discordant pairs 的二项精确检验
     （A vs B、A vs C）——配对设计的主检验。
  3. Bootstrap 95% CI：每臂 confirmed 率的 percentile 区间（B=10000 重采样）。

口径：不做多重比较校正默认输出（3 组两两比较用 Holm 步降在 --holm 时给出）；
小样本如实警告——这是消融稳定性证据的量化，不是临床级功效分析。

用法：
  python scripts/three_arm_stats.py --json _runtime_cache/three_arm_result.json [--holm]
输出：docs/reports/THREE_ARM_STATS.md（脚本领地勿手改）+ stdout 摘要
"""
from __future__ import annotations

import argparse
import itertools
import json
import math
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORT_OUT = ROOT / "docs" / "reports" / "THREE_ARM_STATS.md"
BOOTSTRAP_N = 10000
BOOTSTRAP_SEED = 20261203


# ---------------------------------------------------------------------------
# 数据装载：多文件合并，endpoint 为配对键
# ---------------------------------------------------------------------------

def load_arms(paths: list[str]) -> dict[str, dict[str, list[int]]]:
    """返回 {arm: {endpoint: [0/1, ...]}}——同端点多次运行的结果按序累积。"""
    arms: dict[str, dict[str, list[int]]] = {}
    for p in paths:
        data = json.loads(Path(p).read_text("utf-8"))
        for arm in data.get("arms", []):
            name = arm["arm"]
            bucket = arms.setdefault(name, {})
            for r in arm.get("results", []):
                ep = r["endpoint"]
                bucket.setdefault(ep, []).append(1 if r.get("confirmed") else 0)
    return arms


def arm_series(arms: dict, name: str) -> list[int]:
    """把 {endpoint: [0/1,...]} 摊平成 confirmed 序列（运行×端点）。"""
    seq: list[int] = []
    for ep in sorted(arms.get(name, {})):
        seq.extend(arms[name][ep])
    return seq


def paired(arms: dict, a: str, b: str) -> tuple[list[int], list[int]]:
    """取两臂共同端点的均值序列（多轮运行取均值>0.5 判 1）。"""
    ea, eb = arms.get(a, {}), arms.get(b, {})
    common = sorted(set(ea) & set(eb))
    va = [1 if sum(ea[e]) / len(ea[e]) > 0.5 else 0 for e in common]
    vb = [1 if sum(eb[e]) / len(eb[e]) > 0.5 else 0 for e in common]
    return va, vb


# ---------------------------------------------------------------------------
# Mann-Whitney U（正态近似 + 小样本精确枚举）
# ---------------------------------------------------------------------------

def _rankdata(xs: list[float]) -> list[float]:
    """平均秩（并列取均值）。"""
    order = sorted(range(len(xs)), key=lambda i: xs[i])
    ranks = [0.0] * len(xs)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and xs[order[j + 1]] == xs[order[i]]:
            j += 1
        avg = (i + j) / 2 + 1
        for k in range(i, j + 1):
            ranks[order[k]] = avg
        i = j + 1
    return ranks


def mann_whitney_u(x: list[int], y: list[int]) -> tuple[float, float]:
    """返回 (U, p)。n1*n2<=组合数可行时精确枚举，否则正态近似带并列校正。"""
    n1, n2 = len(x), len(y)
    if n1 == 0 or n2 == 0:
        return float("nan"), float("nan")
    ranks = _rankdata([float(v) for v in x + y])
    r1 = sum(ranks[:n1])
    u1 = r1 - n1 * (n1 + 1) / 2
    u2 = n1 * n2 - u1
    u = min(u1, u2)
    # 精确枚举上限：C(24,12)≈2.7M 可承受；超过用正态近似
    if n1 + n2 <= 22 and math.comb(n1 + n2, n1) <= 300000:
        allv = x + y
        obs_u = u
        cnt = 0
        total = 0
        for idx in itertools.combinations(range(n1 + n2), n1):
            xs = [allv[i] for i in idx]
            ys = [allv[i] for i in range(n1 + n2) if i not in idx]
            rk = _rankdata([float(v) for v in xs + ys])
            uu = min(sum(rk[:n1]) - n1 * (n1 + 1) / 2, n1 * n2 - (sum(rk[:n1]) - n1 * (n1 + 1) / 2))
            total += 1
            if uu <= obs_u:
                cnt += 1
        return u, cnt / total
    mu = n1 * n2 / 2
    # 并列校正
    vals = {}
    for v in x + y:
        vals[v] = vals.get(v, 0) + 1
    tie_term = sum(t ** 3 - t for t in vals.values())
    n = n1 + n2
    sigma = math.sqrt(n1 * n2 / 12 * ((n + 1) - tie_term / (n * (n - 1))))
    if sigma == 0:
        return u, 1.0
    z = (u - mu + 0.5) / sigma  # 连续性校正
    p = 2 * _norm_sf(abs(z))
    return u, p


def _norm_sf(z: float) -> float:
    """标准正态 survival function（Abramowitz-Stegun 7.1.26）。"""
    t = 1 / (1 + 0.2316419 * z)
    d = 0.3989422804014327 * math.exp(-z * z / 2)
    p = d * t * (0.319381530 + t * (-0.356563782 + t * (1.781477937 + t * (-1.821255978 + t * 1.330274429))))
    return p


# ---------------------------------------------------------------------------
# McNemar 配对（二项精确）
# ---------------------------------------------------------------------------

def mcnemar(a: list[int], b: list[int]) -> tuple[int, int, float]:
    """返回 (n01, n10, p)——discordant 计数的二项双侧精确 p。"""
    n01 = sum(1 for x, y in zip(a, b) if x == 0 and y == 1)
    n10 = sum(1 for x, y in zip(a, b) if x == 1 and y == 0)
    n = n01 + n10
    if n == 0:
        return n01, n10, 1.0
    k = min(n01, n10)
    p = sum(math.comb(n, i) for i in range(0, k + 1)) / 2 ** n * 2
    return n01, n10, min(1.0, p)


# ---------------------------------------------------------------------------
# Bootstrap CI
# ---------------------------------------------------------------------------

def bootstrap_ci(seq: list[int], b: int = BOOTSTRAP_N, seed: int = BOOTSTRAP_SEED) -> tuple[float, float, float]:
    if not seq:
        return float("nan"), float("nan"), float("nan")
    rng = random.Random(seed)
    n = len(seq)
    mean = sum(seq) / n
    stats = []
    for _ in range(b):
        s = [seq[rng.randrange(n)] for _ in range(n)]
        stats.append(sum(s) / n)
    stats.sort()
    lo = stats[int(0.025 * (b - 1))]
    hi = stats[int(0.975 * (b - 1))]
    return mean, lo, hi


# ---------------------------------------------------------------------------
# Holm 步降校正
# ---------------------------------------------------------------------------

def holm(pvals: list[float]) -> list[float]:
    order = sorted(range(len(pvals)), key=lambda i: pvals[i])
    m = len(pvals)
    adj = [0.0] * m
    prev = 0.0
    for rank, i in enumerate(order):
        a = min(1.0, (m - rank) * pvals[i])
        a = max(a, prev)
        prev = a
        adj[i] = a
    return adj


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------

def run(paths: list[str], holm_flag: bool) -> dict:
    arms = load_arms(paths)
    names = sorted(arms)
    pairs = list(itertools.combinations(names, 2))

    pair_rows = []
    for a, b in pairs:
        ua = arm_series(arms, a)
        ub = arm_series(arms, b)
        u, p_mw = mann_whitney_u(ua, ub)
        pa, pb = paired(arms, a, b)
        n01, n10, p_mc = mcnemar(pa, pb)
        pair_rows.append({"a": a, "b": b, "n_a": len(ua), "n_b": len(ub),
                          "u": u, "p_mw": p_mw,
                          "n01": n01, "n10": n10, "p_mc": p_mc})
    if holm_flag and pair_rows:
        adj = holm([r["p_mw"] for r in pair_rows])
        for r, p in zip(pair_rows, adj):
            r["p_mw_holm"] = p

    ci_rows = []
    for name in names:
        seq = arm_series(arms, name)
        mean, lo, hi = bootstrap_ci(seq)
        ci_rows.append({"arm": name, "n": len(seq), "k": sum(seq),
                        "rate": mean, "lo": lo, "hi": hi})

    return {"inputs": paths, "pairs": pair_rows, "ci": ci_rows,
            "small_sample_warn": any(r["n_a"] < 12 or r["n_b"] < 12 for r in pair_rows)}


def write_report(res: dict) -> Path:
    lines = [
        "# THREE_ARM_STATS（P5 三臂统计显著性，脚本生成勿手改）", "",
        f"- 输入：{', '.join(res['inputs'])}",
        f"- 方法：Mann-Whitney U（端点 confirmed 序列）+ McNemar 配对 + Bootstrap 95% CI（B={BOOTSTRAP_N}, seed={BOOTSTRAP_SEED}）",
        "",
    ]
    if res.get("small_sample_warn"):
        lines.append("> ⚠️ 小样本警告：任一臂序列 n<12——p 值功效有限，稳定性证据仍以多轮复现一致为主，p 值是辅助量化。")
        lines.append("")
    lines += ["## 各臂 confirmed 率 Bootstrap 95% CI", "",
              "| 臂 | k/n | rate | 95% CI |", "|---|---|---|---|"]
    for r in res["ci"]:
        lines.append(f"| {r['arm']} | {r['k']}/{r['n']} | {r['rate']:.3f} | [{r['lo']:.3f}, {r['hi']:.3f}] |")
    lines += ["", "## 两两比较", "",
              "| 对 | U | p(MWU) | discordant(0→1/1→0) | p(McNemar) |", "|---|---|---|---|---|"]
    for r in res["pairs"]:
        mw = f"{r['p_mw']:.4f}"
        if "p_mw_holm" in r:
            mw += f" (holm {r['p_mw_holm']:.4f})"
        lines.append(f"| {r['a']} vs {r['b']} | {r['u']:.0f} | {mw} | {r['n01']}/{r['n10']} | {r['p_mc']:.4f} |")
    lines += ["", "## 结论模板（按数据回填）", ""]
    best = max(res["ci"], key=lambda r: r["rate"])
    others = [r for r in res["ci"] if r is not best]
    lines.append(f"- 最优臂：{best['arm']}（rate={best['rate']:.3f}）")
    for o in others:
        pair = next((p for p in res["pairs"] if {p["a"], p["b"]} == {best["arm"], o["arm"]}), None)
        if pair:
            sig = "显著" if min(pair.get("p_mw_holm", pair["p_mw"]), pair["p_mc"]) < 0.05 else "不显著"
            lines.append(f"- {best['arm']} vs {o['arm']}：{sig}（p_mw={pair['p_mw']:.4f}, p_mc={pair['p_mc']:.4f}）")
    lines.append("- 路线图口径：『只有在留出集上稳定获益，才扩大主导范围』——显著性不足即维持确定性主导，不扩 LLM 调度权。")
    out = REPORT_OUT
    out.write_text("\n".join(lines), "utf-8")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="三臂对照统计显著性")
    ap.add_argument("--json", action="append", required=True, help="three_arm json 路径，可多次")
    ap.add_argument("--holm", action="store_true", help="Mann-Whitney p 值做 Holm 步降校正")
    args = ap.parse_args()
    res = run(args.json, args.holm)
    out = write_report(res)
    print(f"[three-arm-stats] 报告写入 {out}")
    for r in res["pairs"]:
        print(f"  {r['a']} vs {r['b']}: p_mw={r['p_mw']:.4f} p_mc={r['p_mc']:.4f} discordant={r['n01']}/{r['n10']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
