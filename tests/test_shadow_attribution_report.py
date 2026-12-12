#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L3 聚合脚本（`scripts/shadow_attribution_report.py`）的守卫。

## 这个脚本最容易错在哪

它不是"读 jsonl 打印"这么简单——它要回答「候选判据值不值得落地」。
一旦它把边界情况报成正常，人就会按错误的证据改判据。所以这里的用例全部是
**曾经真实写错的判据**，每条都记录当时的错法：

1. **空账本判成「跑了但没分歧」**：`summarize_records([])` 返回的是**全零字典**
   而不是空字典，`if not overall` 永远为假 ⇒ 空账本打出一张全零表。
   真相是「根本没记录」，方向完全相反。
2. **把采样当全量**：`RECORD_DIVERGENCE` 档位下 8 个样例只落 1 行，
   断言 `>= 2` 会误报。数量断言前必须先确认采样档位。
3. **降级混进分歧率**：候选判据自己炸了 100 次，会显示「分歧 100%」。
   降级必须是单独的桶，且在报告里排在最前面提示。
4. **两个分歧方向混看**：`primary=False → shadow=True`（生产漏报）和
   `primary=True → shadow=False`（生产误报）行动计划完全相反，
   混在一起只剩一个没有行动含义的数字。

脚本只读账本、只写 `_runtime_cache/`（gitignored）与显式 `--out` 指定的路径，
**不修改任何判据** —— 这条红线由 `test_script_never_touches_src` 用 AST 守住。
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "shadow_attribution_report.py"

if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import shadow_attribution_report as sar  # noqa: E402


def _write_ledger(path: Path, rows: list) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    return path


def _row(predicate="p", primary=True, shadow=True, divergence=False, **kw):
    row = {
        "predicate": predicate,
        "primary": primary,
        "shadow": shadow,
        "divergence": divergence,
        "input_digest": "abc123",
        "input_chars": 10,
        "context": "ctx",
        "ts": 1_700_000_000.0,
    }
    row.update(kw)
    return row


# ---------------------------------------------------------------------------
# 1. 账本读取的容错
# ---------------------------------------------------------------------------
class TestLedgerLoading:
    def test_missing_file_returns_empty(self, tmp_path):
        assert sar.load_records(tmp_path / "nope.jsonl") == []

    def test_blank_lines_are_skipped(self, tmp_path):
        p = tmp_path / "l.jsonl"
        p.write_text("\n\n" + json.dumps(_row()) + "\n\n", encoding="utf-8")
        assert len(sar.load_records(p)) == 1

    def test_corrupt_line_is_counted_not_swallowed(self, tmp_path):
        """并发写撞出的半行不能静默消失 —— 否则「2000 行」和「12 行」之间那 1988 行凭空蒸发。"""
        p = tmp_path / "l.jsonl"
        p.write_text(
            json.dumps(_row()) + "\n" + '{"broken": \n' + json.dumps(_row()) + "\n",
            encoding="utf-8",
        )
        rows = sar.load_records(p)
        assert len(rows) == 3
        assert sum(1 for r in rows if r.get("_corrupt")) == 1

    def test_non_dict_json_is_flagged(self, tmp_path):
        p = tmp_path / "l.jsonl"
        p.write_text("[1, 2, 3]\n", encoding="utf-8")
        rows = sar.load_records(p)
        assert len(rows) == 1 and rows[0]["_corrupt"] is True


# ---------------------------------------------------------------------------
# 2. 空账本必须报「没记录」，不能打全零表
# ---------------------------------------------------------------------------
class TestEmptyLedgerIsNotAnEmptyResult:
    def test_summarize_of_empty_is_all_zero_dict(self):
        """记录这条事实：`summarize_records([])` 不是空字典。

        第一版报告就是靠 `if not overall` 判空 ⇒ 永远为假 ⇒ 空账本打出全零表，
        读起来像「跑了，没有分歧」。
        """
        s = sar.summarize_records([])
        assert s["seen"] == 0
        assert s["divergence_rate"] == 0.0
        assert bool(s) is True  # 非空字典 —— 这就是坑

    def test_report_says_no_records_when_window_is_empty(self, tmp_path):
        ledger = _write_ledger(tmp_path / "empty.jsonl", [])
        text = sar.render_markdown(
            ledger=ledger,
            total=0,
            corrupt=0,
            windowed=0,
            overall=sar.summarize_records([]),
            by_pred={},
            samples=sar.divergence_samples([]),
            since_minutes=0.0,
        )
        assert "窗口内没有任何记录" in text
        assert "SHADOW_PREDICATE_ENABLED" in text
        # 关键：不能出现那张会误导人的总体表
        assert "| seen |" not in text

    def test_window_filter_can_empty_a_nonempty_ledger(self, tmp_path):
        ledger = _write_ledger(tmp_path / "old.jsonl", [_row(ts=1.0)])
        raw = sar.load_records(ledger)
        assert len(raw) == 1
        assert sar.filter_since(raw, 60.0) == []


# ---------------------------------------------------------------------------
# 3. 降级与分歧分离
# ---------------------------------------------------------------------------
class TestDegradedSeparateFromDivergence:
    def test_all_degraded_shows_warning_not_rate(self, tmp_path):
        rows = [_row(shadow=None, divergence=False) for _ in range(6)]
        overall = sar.summarize_records(rows)
        assert overall["degraded"] == 6
        assert overall["divergent"] == 0
        assert overall["divergence_rate"] == 0.0
        text = sar.render_markdown(
            ledger=tmp_path / "l.jsonl",
            total=6,
            corrupt=0,
            windowed=6,
            overall=overall,
            by_pred=sar.group_by_predicate(rows),
            samples=sar.divergence_samples(rows),
            since_minutes=0.0,
        )
        assert "降级率" in text and "先修候选判据" in text

    def test_half_degraded_triggers_warning(self, tmp_path):
        rows = [_row(shadow=None, divergence=False)] * 3 + [_row()] * 3
        overall = sar.summarize_records(rows)
        text = sar.render_markdown(
            ledger=tmp_path / "l.jsonl",
            total=6,
            corrupt=0,
            windowed=6,
            overall=overall,
            by_pred={},
            samples=[],
            since_minutes=0.0,
        )
        assert "降级率" in text

    def test_mostly_healthy_does_not_warn(self, tmp_path):
        rows = [_row()] * 9 + [_row(shadow=None, divergence=False)]
        text = sar.render_markdown(
            ledger=tmp_path / "l.jsonl",
            total=10,
            corrupt=0,
            windowed=10,
            overall=sar.summarize_records(rows),
            by_pred={},
            samples=[],
            since_minutes=0.0,
        )
        assert "降级率" not in text


# ---------------------------------------------------------------------------
# 4. 两个方向必须分开
# ---------------------------------------------------------------------------
class TestDivergenceDirections:
    def test_widened_and_narrowed_are_separated(self):
        rows = [
            _row(primary=False, shadow=True, divergence=True),   # 生产漏报
            _row(primary=True, shadow=False, divergence=True),   # 生产误报
            _row(primary=True, shadow=False, divergence=True),   # 生产误报
        ]
        groups = sar.divergence_samples(rows)
        by_dir = {g["direction"]: g["rows"] for g in groups}
        assert len(by_dir["生产漏报（候选更宽）"]) == 1
        assert len(by_dir["生产误报（候选更窄）"]) == 2

    def test_non_divergent_rows_are_excluded(self):
        rows = [_row(primary=True, shadow=True, divergence=False)]
        groups = sar.divergence_samples(rows)
        assert all(g["rows"] == [] for g in groups)

    def test_limit_is_per_direction_not_global(self):
        rows = [
            _row(primary=False, shadow=True, divergence=True) for _ in range(10)
        ] + [
            _row(primary=True, shadow=False, divergence=True) for _ in range(10)
        ]
        groups = sar.divergence_samples(rows, limit=3)
        assert [len(g["rows"]) for g in groups] == [3, 3]

    def test_report_renders_both_directions(self, tmp_path):
        rows = [
            _row(primary=False, shadow=True, divergence=True),
            _row(primary=True, shadow=False, divergence=True),
        ]
        text = sar.render_markdown(
            ledger=tmp_path / "l.jsonl",
            total=2,
            corrupt=0,
            windowed=2,
            overall=sar.summarize_records(rows),
            by_pred=sar.group_by_predicate(rows),
            samples=sar.divergence_samples(rows),
            since_minutes=0.0,
        )
        assert "生产漏报（候选更宽） —— 1 条样本" in text
        assert "生产误报（候选更窄） —— 1 条样本" in text


# ---------------------------------------------------------------------------
# 5. 按判据分解不能自我嵌套
# ---------------------------------------------------------------------------
class TestGroupByPredicate:
    def test_no_nested_by_predicate(self):
        """第一版把 `summarize_records` 的返回值原样塞进 dict，
        每个判据里又带一份全部判据的 by_predicate ⇒ 单条记录打出两层嵌套。"""
        rows = [_row(predicate="a"), _row(predicate="b")]
        grouped = sar.group_by_predicate(rows)
        assert set(grouped) == {"a", "b"}
        for stat in grouped.values():
            assert "by_predicate" not in stat

    def test_unnamed_predicate_gets_a_placeholder(self):
        rows = [{"primary": True, "shadow": True, "divergence": False}]
        assert list(sar.group_by_predicate(rows)) == ["<unnamed>"]

    def test_corrupt_rows_are_excluded(self):
        rows = [{"_corrupt": True, "raw": "x"}, _row(predicate="a")]
        assert set(sar.group_by_predicate(rows)) == {"a"}


# ---------------------------------------------------------------------------
# 6. 时间窗
# ---------------------------------------------------------------------------
class TestSinceFilter:
    def test_zero_means_everything(self):
        rows = [_row(ts=1.0), _row(ts=2.0)]
        assert sar.filter_since(rows, 0.0) == rows

    def test_iso_string_timestamp_is_not_a_crash(self):
        rows = [{"ts": "not-a-number"}, _row(ts=1.0)]
        assert len(sar.filter_since(rows, 60.0)) == 0

    def test_missing_timestamp_is_treated_as_zero(self):
        rows = [{"primary": True, "shadow": True, "divergence": False}]
        assert sar.filter_since(rows, 60.0) == []


# ---------------------------------------------------------------------------
# 7. 红线 + CLI 冒烟
# ---------------------------------------------------------------------------
_WRITE_ATTRS = ("write_text", "write_bytes", "unlink", "rename", "replace", "rmdir")
# 允许被写的接收者。`tmp` 是 `target` 旁边的临时文件，`target` 来自 `--out`
# 或 `DEFAULT_OUT`（两者都已被单独断言落在 `_runtime_cache/`）。
_ALLOWED_RECEIVERS = ("tmp", "target", "fh")


def find_write_targets(src: str) -> list[tuple[int, str]]:
    """收集所有写/删/改操作的目标表达式文本。

    第一版守卫是「脚本里不得出现字符串常量 `'src'`」，结果误伤了
    `if str(ROOT / "src") not in sys.path:` —— 那是**读**，为了 import
    `vulnclaw.core.shadow_predicate`。字符串出现 ≠ 写操作。
    真正要守的是「写目标必须来自输出路径」，所以看 AST 的调用接收者。
    """
    tree = ast.parse(src)
    hits: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in _WRITE_ATTRS:
                hits.append((node.lineno, ast.unparse(node.func.value)))
    return hits


def check_write_targets(src: str) -> list[tuple[int, str]]:
    """返回不合规的写目标（空列表 = 合规）。"""
    bad: list[tuple[int, str]] = []
    for lineno, target in find_write_targets(src):
        ok = any(target == allowed or target.startswith(allowed + ".") for allowed in _ALLOWED_RECEIVERS)
        if not ok:
            bad.append((lineno, f"写目标 {target!r} 不在白名单 {_ALLOWED_RECEIVERS} 内"))
    return bad


class TestRedLines:
    def test_script_only_writes_to_the_output_path(self):
        """L3 的职责是产出**证据**，改判据永远是人的动作（且必须配 benchmark 差分）。"""
        problems = check_write_targets(SCRIPT.read_bytes().decode("utf-8"))
        assert not problems, (
            "shadow_attribution_report 出现了非输出路径的写操作 —— "
            f"{problems}。L3 聚合只产证据，不改判据。"
        )

    def test_write_target_checker_has_teeth(self):
        """负向对照：把写目标换成 `src` 路径，检查器必须命中。"""
        synthetic = (
            "from pathlib import Path\n"
            "def f(root):\n"
            "    (root / 'src' / 'vulnclaw' / 'core' / 'x.py').write_text('boom')\n"
        )
        problems = check_write_targets(synthetic)
        assert len(problems) == 1
        assert "不在白名单" in problems[0][1]

    def test_write_target_checker_allows_output_path_writes(self):
        synthetic = (
            "def f(tmp, target):\n"
            "    tmp.write_text('x')\n"
            "    tmp.replace(target)\n"
            "    target.parent.mkdir(parents=True, exist_ok=True)\n"
        )
        assert check_write_targets(synthetic) == []

    def test_default_output_is_gitignored_runtime_dir(self):
        """默认落点必须是 `_runtime_cache/`。

        `docs/reports/` 的政策是「能从当前树确定性再生」，而这份报告的数字取决于
        本机跑过多少次扫描 ⇒ 属于机器状态快照，入库只会让 git 长期携带错数字。
        """
        assert "_runtime_cache" in str(sar.DEFAULT_OUT)
        assert "docs" not in str(sar.DEFAULT_OUT)


class TestCliSmoke:
    def test_summary_mode_on_real_ledger_shape(self, tmp_path):
        ledger = _write_ledger(tmp_path / "l.jsonl", [_row(primary=False, shadow=True, divergence=True)])
        proc = subprocess.run(
            [sys.executable, "-X", "utf8", str(SCRIPT), "--ledger", str(ledger)],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=120, cwd=str(ROOT),
            stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
        )
        assert proc.returncode == 0, proc.stderr[-2000:]
        assert "RECORDS=1" in proc.stdout
        assert '"divergent": 1' in proc.stdout

    def test_md_mode_writes_atomically(self, tmp_path):
        ledger = _write_ledger(tmp_path / "l.jsonl", [_row(divergence=False)])
        out = tmp_path / "out" / "r.md"
        proc = subprocess.run(
            [sys.executable, "-X", "utf8", str(SCRIPT), "--ledger", str(ledger),
             "--md", "--out", str(out)],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=120, cwd=str(ROOT),
            stdin=subprocess.DEVNULL,  # WinError 6: pytest capture 下 std 句柄失效
        )
        assert proc.returncode == 0, proc.stderr[-2000:]
        assert out.exists()
        assert not out.with_suffix(".md.tmp").exists(), "临时文件没有 rename 掉"
        assert "# 影子判据归因报告" in out.read_text(encoding="utf-8")
