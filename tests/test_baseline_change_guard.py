# -*- coding: utf-8 -*-
"""T5 基线变更棘轮守卫（软门槛）：账本与基线必须同步。

治理来源：docs/design/ANTI_REGRESSION_GOVERNANCE_PLAN.md §2.1（E 的反向棘轮）。
守卫语义（刻意不断言 TP 的具体数值——它会随正常语义演进变化）：
1. 账本 docs/records/BASELINE_LEDGER.md 必须存在且非空；
2. 棘轮：基线 total.TP == 账本最后一条 tp_after ⇒ 直接手改基线（绕过
   scripts/bench_update.py）会让两者失配而红；
3. 账本 JSONL 每行可 json.loads（坏行直接抛异常 ⇒ 本测试红）；
4. 负向对照：往账本塞一条假 tp_after ⇒ 棘轮测试（子进程实跑）必须红；
   恢复原账本后必须绿。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "tests" / "fixtures" / "benchmark_baseline.json"
LEDGER = ROOT / "docs" / "records" / "BASELINE_LEDGER.md"
SELF = "tests/test_baseline_change_guard.py"


def _ledger_entries(text: str) -> list:
    """抽取账本中的 JSONL 行并逐行 json.loads；坏行抛异常 ⇒ 调用方测试红。"""
    entries = []
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("{") and line.endswith("}"):
            entries.append(json.loads(line))
    return entries


def test_ledger_exists_and_nonempty() -> None:
    assert LEDGER.is_file(), f"基线变更账本缺失：{LEDGER}"
    text = LEDGER.read_text(encoding="utf-8").strip()
    assert text, f"基线变更账本是空文件：{LEDGER}"


def test_ledger_json_lines_parseable() -> None:
    text = LEDGER.read_text(encoding="utf-8")
    entries = _ledger_entries(text)  # 坏 JSON 行会在这里抛异常
    assert entries, "账本里没有任何 JSONL 条目（```jsonl 块缺失或为空）"


def test_ratchet_ledger_matches_baseline() -> None:
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    current_tp = int(baseline["total"]["TP"])
    entries = _ledger_entries(LEDGER.read_text(encoding="utf-8"))
    assert entries, "账本里没有任何 JSONL 条目，无法做棘轮比对"
    last = entries[-1]
    assert "tp_after" in last, f"账本最后一条缺少 tp_after 字段：{last}"
    ledger_tp = int(last["tp_after"])
    assert ledger_tp == current_tp, (
        f"棘轮失配：基线 total.TP={current_tp}，账本最后一条"
        f"(entry={last.get('entry')}) tp_after={ledger_tp}。基线很可能被绕过 "
        f"scripts/bench_update.py 直接修改，或该变更未记入 "
        f"docs/records/BASELINE_LEDGER.md。"
    )


def test_negative_control_fake_tp_turns_ratchet_red_then_green() -> None:
    """负向对照：假 tp_after 写进账本 ⇒ 子进程实跑棘轮测试必须红；恢复后必须绿。"""
    original = LEDGER.read_bytes()
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    fake_tp = int(baseline["total"]["TP"]) + 999
    fake_entry = json.dumps(
        {
            "entry": 99999,
            "kind": "negative_control",
            "operator": "test_baseline_change_guard",
            "tp_after": fake_tp,
            "reason": "负向对照临时条目：验证棘轮守卫会红；由测试写入并在 finally 恢复",
        },
        ensure_ascii=False,
    )
    text = original.decode("utf-8")
    idx = text.rstrip().rfind("```")
    assert idx != -1, "账本缺少收尾围栏，负向对照无法注入"
    mutated = text[:idx] + fake_entry + "\n" + text[idx:]
    LEDGER.write_text(mutated, encoding="utf-8")
    cmd = [
        sys.executable, "-m", "pytest",
        f"{SELF}::test_ratchet_ledger_matches_baseline",
        "-q", "-x", "-p", "no:cacheprovider",
    ]
    try:
        red = subprocess.run(
            cmd, cwd=str(ROOT), env=dict(os.environ),
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=600,
            stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
        )
        assert red.returncode != 0, (
            "负向对照失败：账本被塞入假 tp_after 后棘轮测试仍然绿——守卫没有牙齿。\n"
            f"stdout 末尾：{red.stdout[-1500:]}"
        )
    finally:
        LEDGER.write_bytes(original)
    green = subprocess.run(
        cmd, cwd=str(ROOT), env=dict(os.environ),
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=600,
        stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
    )
    assert green.returncode == 0, (
        "负向对照收尾失败：恢复原账本后棘轮测试仍红。\n"
        f"stdout 末尾：{green.stdout[-1500:]}"
    )
