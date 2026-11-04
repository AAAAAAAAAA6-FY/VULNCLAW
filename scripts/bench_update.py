#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""bench_update.py —— 基准基线（benchmark_baseline.json）唯一合法变更入口。

治理来源：docs/design/ANTI_REGRESSION_GOVERNANCE_PLAN.md §2.1「E 的反向棘轮」。
§2.1 的教训：修 FP 与修 FN 都会让基准变化；如果允许直接重存基线，任何方向的
变化都能"变绿"——等于重新定义正确。11-01 修 HostHeaderEngine 的 CDN 错误页
误报时就发生过一次（直接重存、无记录），见 docs/records/BASELINE_LEDGER.md
的「历史欠账」一节。

本工具的纪律：
1. 必须带 --reason，否则退出码 2，不跑 benchmark、不碰基线、不写账本；
2. 跑一次 `benchmark.py --save`，对比新旧 TP/FN/FP/TN 四项计数；
3. TP 数任何变化 = 语义级变更，由 --reason 显式确认并在账本留痕
   （tp_before / tp_after / tp_delta）；
4. 每次成功执行追加一条 JSONL 账本条目到 docs/records/BASELINE_LEDGER.md；
5. benchmark 失败（非 0 退出码）或账本追加失败时回滚基线字节，
   保持不变式「基线变更 ⟺ 账本条目」。

用法：
    python scripts/bench_update.py --reason "修 HostHeaderEngine CDN 错误页 FP：FP 4→0，见事故档案 #xxx"
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BENCHMARK = ROOT / "scripts" / "benchmark.py"
BASELINE = ROOT / "tests" / "fixtures" / "benchmark_baseline.json"
LEDGER = ROOT / "docs" / "records" / "BASELINE_LEDGER.md"

# 离线护栏（与 benchmark.py 内同型）：必须在启动子进程之前设置好环境，
# 子进程会继承。默认关闭 AI 探针与 XSS 浏览器验证，保证 re-bless 过程
# 本身离线、可重复、不耗大模型配额。
os.environ.setdefault("AI_PROBE_ENABLED", "0")
os.environ.setdefault("XSS_BROWSER_VERIFY", "0")

CN_TZ = timezone(timedelta(hours=8))


def _totals(doc: dict) -> dict:
    t = doc.get("total") or {}
    return {k: int(t.get(k, 0)) for k in ("TP", "FN", "FP", "TN")}


def _read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _ledger_jsonl_entries(text: str) -> list:
    """从账本 markdown 抽取 JSONL 行（以 { 开头、以 } 结尾的行），逐行 json.loads。"""
    out = []
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("{") and line.endswith("}"):
            out.append(json.loads(line))
    return out


def _append_ledger_entry(entry: dict) -> None:
    """把一条 JSONL 追加进账本最后一个 ```jsonl 围栏块（闭合围栏之前一行）。"""
    text = LEDGER.read_text(encoding="utf-8")
    lines = text.splitlines()
    open_idx = None
    for i, ln in enumerate(lines):
        if ln.strip() == "```jsonl":
            open_idx = i  # 取最后一个 jsonl 块
    if open_idx is None:
        raise RuntimeError(
            "账本缺少 ```jsonl 围栏块，结构被破坏——禁止自动修复，"
            "请人工检查 docs/records/BASELINE_LEDGER.md"
        )
    close_idx = None
    for j in range(open_idx + 1, len(lines)):
        if lines[j].strip() == "```":
            close_idx = j
            break
    if close_idx is None:
        raise RuntimeError(
            "账本 ```jsonl 围栏块未闭合——禁止自动修复，请人工检查 docs/records/BASELINE_LEDGER.md"
        )
    lines.insert(close_idx, json.dumps(entry, ensure_ascii=False))
    LEDGER.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001 - 控制台编码不可调时按原样输出
            pass

    ap = argparse.ArgumentParser(
        description="基准基线唯一合法变更入口（--reason 必填；TP 变化必须经它显式确认）"
    )
    ap.add_argument(
        "--reason",
        help="本次基线变更的理由（必填）。TP 变化时它就是显式确认记录，须说明对应的修 FP/FN 事实与证据。",
    )
    args = ap.parse_args()

    reason = (args.reason or "").strip()
    if not reason:
        print(
            "基线变更必须带理由：python scripts/bench_update.py --reason \"<为什么这次 re-bless 是合法的>\"",
            file=sys.stderr,
        )
        return 2

    print(f"[bench_update] reason={reason!r}")
    old_doc = _read_json(BASELINE) if BASELINE.exists() else None
    old_totals = _totals(old_doc) if old_doc else None
    old_bytes = BASELINE.read_bytes() if BASELINE.exists() else None

    print(
        "[bench_update] 运行 benchmark --save "
        f"(AI_PROBE_ENABLED={os.environ.get('AI_PROBE_ENABLED')} "
        f"XSS_BROWSER_VERIFY={os.environ.get('XSS_BROWSER_VERIFY')}) ..."
    )
    proc = subprocess.run([sys.executable, str(BENCHMARK), "--save"], cwd=str(ROOT))
    if proc.returncode != 0:
        if old_bytes is not None:
            BASELINE.write_bytes(old_bytes)
            print(
                f"[bench_update] benchmark 退出码 {proc.returncode}：已回滚基线字节，未写账本",
                file=sys.stderr,
            )
        else:
            print(f"[bench_update] benchmark 退出码 {proc.returncode}（无旧基线可回滚）", file=sys.stderr)
        return proc.returncode

    if not BASELINE.exists():
        print("[bench_update] benchmark 声称成功但基线文件不存在——终止", file=sys.stderr)
        return 1
    new_doc = _read_json(BASELINE)
    new_totals = _totals(new_doc)

    def _delta(key: str):
        if old_totals is None:
            return None
        return new_totals[key] - old_totals[key]

    # 账本结构自检先于基线落地：账本坏了就不允许这次变更生效
    try:
        prev = _ledger_jsonl_entries(LEDGER.read_text(encoding="utf-8")) if LEDGER.exists() else []
    except Exception as exc:  # noqa: BLE001
        if old_bytes is not None:
            BASELINE.write_bytes(old_bytes)
        print(
            f"[bench_update] 账本存在但 JSONL 解析失败（{exc}）——禁止在坏账本上追加；已回滚基线",
            file=sys.stderr,
        )
        return 1

    entry = {
        "timestamp": datetime.now(CN_TZ).isoformat(timespec="seconds"),
        "kind": "bench_update",
        "operator": "bench_update",
        "tp_before": old_totals["TP"] if old_totals else None,
        "tp_after": new_totals["TP"],
        "tp_delta": _delta("TP"),
        "fn_after": new_totals["FN"],
        "fp_after": new_totals["FP"],
        "tn_after": new_totals["TN"],
        "fn_delta": _delta("FN"),
        "fp_delta": _delta("FP"),
        "tn_delta": _delta("TN"),
        "reason": reason,
        "benchmark_exit_code": proc.returncode,
    }
    if prev:
        last_no = prev[-1].get("entry")
        entry["entry"] = int(last_no) + 1 if isinstance(last_no, int) else len(prev) + 1
    else:
        entry["entry"] = 1

    try:
        _append_ledger_entry(entry)
    except Exception as exc:  # noqa: BLE001
        # 不变式优先：账本写不进去，就不允许基线变更落地
        if old_bytes is not None:
            BASELINE.write_bytes(old_bytes)
        print(
            f"[bench_update] 账本追加失败（{exc}）：已回滚基线，本次变更未生效",
            file=sys.stderr,
        )
        return 1

    # 机器侧同款棘轮自检：账本最后一条 tp_after 必须等于现行基线 TP
    last = _ledger_jsonl_entries(LEDGER.read_text(encoding="utf-8"))[-1]
    if last.get("tp_after") != new_totals["TP"]:
        print("[bench_update] 自检失败：账本最后一条 tp_after 与基线 total.TP 不一致", file=sys.stderr)
        return 1

    print("[bench_update] 基线对比：")
    for k in ("TP", "FN", "FP", "TN"):
        b = old_totals[k] if old_totals else None
        d = _delta(k)
        ds = "n/a" if d is None else f"{d:+d}"
        print(f"    {k:>2}  {b} → {new_totals[k]}   (Δ {ds})")
    if entry["tp_delta"] not in (None, 0):
        print(
            f"[bench_update] ⚠️ TP 变化 {entry['tp_before']} → {entry['tp_after']}"
            f"（Δ{entry['tp_delta']:+d}）——这是语义级变更，请确认 --reason 已说明"
            "对应的修 FP/FN 事实与证据。",
            file=sys.stderr,
        )
    print(f"[bench_update] 账本已追加 entry {entry['entry']} → {LEDGER.relative_to(ROOT)}")
    print("[bench_update] 完成。棘轮守卫 tests/test_baseline_change_guard.py 会持续校验 基线↔账本 同步。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
