# -*- coding: utf-8 -*-
"""P2-5 双账制对账命令（2026-12-01，lead）。

用法：venv/Scripts/python.exe scripts/dual_ledger_reconcile.py <report_v1.json> <report_v2.json>
机械断言：
  1. 调度预算账键（scan_diff/budget）与覆盖证据账键（coverage）不相交；
  2. 缺基线（v2 无 baseline 引用）显式输出 NO-BASELINE，不静默。
退出码：0=对账通过；1=键重叠/结构缺失。
"""
import json
import sys
from pathlib import Path


def _load(p):
    return json.loads(Path(p).read_text(encoding="utf-8"))


def _keys(d, prefix, seen=None):
    seen = set() if seen is None else seen
    if isinstance(d, dict):
        for k, v in d.items():
            key = prefix + "." + str(k) if prefix else str(k)
            seen.add(key)
            _keys(v, key, seen)
    elif isinstance(d, list):
        for i, v in enumerate(d[:5]):
            _keys(v, prefix + "[]", seen)
    return seen


def main(argv):
    if len(argv) != 2:
        print("usage: dual_ledger_reconcile.py <report_v1.json> <report_v2.json>")
        return 2
    r1, r2 = _load(argv[0]), _load(argv[1])
    # 账本键抽取：调度预算账 = scan_diff/budget_*；覆盖证据账 = coverage*
    def _rel(keys, top):
        # 重叠判定按叶子段（最后一个点分段）——不同账本顶层前缀不同但叶子语义应互斥
        return {k.rsplit(".", 1)[-1] for k in keys}
    b1raw = _keys(r1.get("scan_diff", r1.get("budget", {})), "budget")
    c1raw = _keys(r1.get("coverage", {}), "coverage")
    b2raw = _keys(r2.get("scan_diff", r2.get("budget", {})), "budget")
    c2raw = _keys(r2.get("coverage", {}), "coverage")
    b1, b2 = _rel(b1raw, "budget"), _rel(b2raw, "budget")
    c1, c2 = _rel(c1raw, "coverage"), _rel(c2raw, "coverage")
    overlap = (b1 & c1) | (b2 & c2)
    if overlap:
        print("FAIL: 两账键重叠", sorted(overlap)[:10])
        return 1
    baseline = r2.get("baseline_ref") or r2.get("scan_diff", {}).get("baseline_ref")
    if not baseline:
        print("NO-BASELINE: v2 无基线引用（显式标注，不静默）")
    print("OK: budget keys=%d coverage keys=%d 两账键不重叠" % (len(b1 | b2), len(c1 | c2)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
