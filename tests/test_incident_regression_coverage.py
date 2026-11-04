# -*- coding: utf-8 -*-
"""T8 事故→防回归资产覆盖账本守卫（REGRESSION_COVERAGE.md）。

四条守卫：
1. 账本存在且表行数 >= 事故档案 md 数量（不许漏登记新档案；允许账本行略多）。
2. 每个表行用 `|` 分隔且状态列 ∈ {COVERED, PARTIAL, UNPROCESSED} 或以 `BLOCKED:` 开头。
3. 资产路径真实性抽查：确定性 seed 抽 10 个声称 COVERED 的行，
   其列出的资产路径文件真实存在——防"账本写 COVERED 但守卫/fixture 根本不存在"的伪造覆盖。
4. 负向对照：账本行数守卫对"删掉一半行的假账本"必须红
   （测试内用临时副本验证判定函数，不改真文件）。
"""
from __future__ import annotations

import random
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INCIDENTS_DIR = ROOT / "docs" / "records" / "incidents"
LEDGER = INCIDENTS_DIR / "REGRESSION_COVERAGE.md"

VALID_STATUSES = {"COVERED", "PARTIAL", "UNPROCESSED"}
# 表行：| [slug](slug.md) | 资产… | 状态 | 依据… |
_ROW_RE = re.compile(r"^\|\s*\[([^\]]+)\]\(([^)]+)\)\s*\|([^|]*)\|([^|]*)\|")


def _incident_files() -> list[Path]:
    return sorted(
        p for p in INCIDENTS_DIR.glob("*.md")
        if p.name not in {"INDEX.md", LEDGER.name}
    )


def _ledger_rows(text: str) -> list[tuple[str, str, str]]:
    """解析表行 → [(slug, asset_cell, status_cell)]，跳过表头与分隔行。"""
    rows = []
    for line in text.splitlines():
        m = _ROW_RE.match(line)
        if not m:
            continue
        slug, link, assets, status = m.groups()
        if link != f"{slug}.md":
            continue  # 表头行（| 事故档案 | …）或异常行
        rows.append((slug, assets.strip(), status.strip()))
    return rows


def test_ledger_exists_and_covers_all_incidents() -> None:
    """守卫①：账本存在且表行数 >= 档案 md 数量（允许略多，不许少）。"""
    assert LEDGER.is_file(), f"账本缺失：{LEDGER}"
    incident_count = len(_incident_files())
    rows = _ledger_rows(LEDGER.read_text(encoding="utf-8"))
    assert incident_count >= 50, f"事故档案数异常（{incident_count}），防误配路径"
    assert len(rows) >= incident_count, (
        f"账本登记 {len(rows)} 行 < 事故档案 {incident_count} 篇——漏登记。"
        f"新事故档案合入时必须同步在 {LEDGER.name} 追加一行。"
    )


def test_ledger_row_status_valid() -> None:
    """守卫②：每行 | 分隔且状态列合法（COVERED/PARTIAL/UNPROCESSED 或 BLOCKED: 前缀）。"""
    rows = _ledger_rows(LEDGER.read_text(encoding="utf-8"))
    assert rows, "账本表行为空——请确认账本格式（| [slug](slug.md) | … | 状态 | … |）"
    bad = [
        slug for slug, _, status in rows
        if status not in VALID_STATUSES and not status.startswith("BLOCKED:")
    ]
    assert not bad, f"状态列非法（须为 COVERED/PARTIAL/UNPROCESSED 或 BLOCKED: 前缀）：{bad[:10]}"


def test_covered_asset_paths_exist_sampled() -> None:
    """守卫③：确定性抽样 10 个 COVERED 行，其资产路径文件真实存在。"""
    rows = [r for r in _ledger_rows(LEDGER.read_text(encoding="utf-8"))
            if r[2] == "COVERED"]
    assert len(rows) >= 5, "COVERED 行少于 5，抽查无意义——请核对账本是否被批量清空"
    k = min(10, len(rows))
    picked = random.Random(20261102).sample(rows, k)
    missing: list[str] = []
    for slug, assets, _ in picked:
        for raw in re.split(r"[、;；]", assets):
            path = raw.strip()
            if not path or path == "—":
                continue
            if not (ROOT / path).is_file():
                missing.append(f"{slug}: {path}")
    assert not missing, f"账本声称 COVERED 但资产文件不存在：{missing}"


def test_row_count_guard_rejects_truncated_ledger() -> None:
    """守卫④（负向对照）：删掉一半行的假账本必须被行数守卫判红。"""
    incident_count = len(_incident_files())
    rows = _ledger_rows(LEDGER.read_text(encoding="utf-8"))
    truncated = rows[: len(rows) // 2]
    # 复用守卫①的判定逻辑（不依赖 pytest 断言）：
    ok = len(truncated) >= incident_count
    assert not ok, (
        "负向对照失败：删掉一半行的假账本仍通过行数判定，"
        f"说明账本行数（{len(rows)}）可能远大于档案数（{incident_count}），守卫失去判红能力。"
    )
