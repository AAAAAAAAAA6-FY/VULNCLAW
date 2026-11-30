# -*- coding: utf-8 -*-
"""scripts/keep_junit.py —— 把最新 junit 复制到 archive 并命名时间戳。

背景（2026-11-21）：_runtime_cache 是易失区，正式全量证据（junit_r70/72/73）
被外部清理流程删过一次，只剩日志尾巴。跑完全量后立刻 `python scripts/keep_junit.py N`，
证据落在 _runtime_cache/archive/junit_rN_<timestamp>.xml + full_rN_<timestamp>.log，
archive 子目录不会被常规清理碰（今天盘点确认 tmp_bigfiles/undefined_reports 之外还在）。
"""
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ARC = ROOT / "_runtime_cache" / "archive"


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: python scripts/keep_junit.py <round>")
        return 2
    n = str(sys.argv[1]).strip()
    ts = time.strftime("%Y%m%d_%H%M%S")
    ARC.mkdir(parents=True, exist_ok=True)
    copied = []
    for name in (f"junit_r{n}.xml", f"full_r{n}.log"):
        src = ROOT / "_runtime_cache" / name
        if src.exists():
            dst = ARC / f"{src.stem}_{ts}{src.suffix}"
            shutil.copy2(src, dst)
            copied.append(dst.name)
    print("kept:", copied or "(nothing found)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())