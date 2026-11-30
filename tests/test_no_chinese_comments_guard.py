"""Ratchet guard for CJK comments and docstrings under src/."""

from __future__ import annotations

import ast
import io
import json
import re
import tokenize
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BASELINE_PATH = ROOT / "tests" / "fixtures" / "chinese_comment_baseline.json"
CJK_PATTERN = re.compile(r"[\u4e00-\u9fff]")
_DOCSTRING_OWNERS = (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)


@dataclass(frozen=True)
class SourceMetrics:
    comment_lines: frozenset[int]
    cjk_comment_lines: frozenset[int]
    comment_total: int


@dataclass(frozen=True)
class TreeMetrics:
    scanned_files: int
    comment_total: int
    comment_line_total: int
    cjk_comment_lines: int


def analyze_source(source: str) -> SourceMetrics:
    """Count comment tokens and AST docstrings, excluding ordinary strings."""
    comment_lines: set[int] = set()
    cjk_comment_lines: set[int] = set()
    comment_total = 0

    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type != tokenize.COMMENT:
            continue
        comment_total += 1
        line = token.start[0]
        comment_lines.add(line)
        if CJK_PATTERN.search(token.string):
            cjk_comment_lines.add(line)

    tree = ast.parse(source)
    for node in ast.walk(tree):
        if not isinstance(node, _DOCSTRING_OWNERS):
            continue
        docstring = ast.get_docstring(node, clean=False)
        if docstring is None:
            continue
        comment_total += 1
        line = node.body[0].lineno
        comment_lines.add(line)
        if CJK_PATTERN.search(docstring):
            cjk_comment_lines.add(line)

    return SourceMetrics(
        comment_lines=frozenset(comment_lines),
        cjk_comment_lines=frozenset(cjk_comment_lines),
        comment_total=comment_total,
    )


def scan_source_tree(src_root: Path) -> TreeMetrics:
    """Scan the current Python files beneath src_root without a file manifest."""
    scanned_files = 0
    comment_total = 0
    comment_locations: set[tuple[str, int]] = set()
    cjk_comment_locations: set[tuple[str, int]] = set()

    for path in sorted(src_root.rglob("*.py")):
        try:
            with tokenize.open(path) as source_file:
                source = source_file.read()
        except FileNotFoundError:
            continue

        metrics = analyze_source(source)
        scanned_files += 1
        comment_total += metrics.comment_total
        relative_path = path.relative_to(src_root).as_posix()
        comment_locations.update((relative_path, line) for line in metrics.comment_lines)
        cjk_comment_locations.update(
            (relative_path, line) for line in metrics.cjk_comment_lines
        )

    return TreeMetrics(
        scanned_files=scanned_files,
        comment_total=comment_total,
        comment_line_total=len(comment_locations),
        cjk_comment_lines=len(cjk_comment_locations),
    )


def test_cjk_comment_scanner_self_check() -> None:
    positive = "# \u4e2d\u6587 comment\nvalue = 'plain'\n"
    negative = "value = '\u4e2d\u6587 string'\n"

    assert analyze_source(positive).cjk_comment_lines == frozenset({1})
    assert analyze_source(negative).cjk_comment_lines == frozenset()


def test_non_comment_strings_are_not_counted() -> None:
    source = (
        "FINDING_TYPE = '\u6f0f\u6d1e\u7c7b\u578b'\n"
        "LOG_MESSAGE = f'\u53d1\u73b0\u6f0f\u6d1e'\n"
        "EVIDENCE = '''\n\u8bc1\u636e\u6a21\u677f\n'''\n"
    )

    assert analyze_source(source).cjk_comment_lines == frozenset()


def test_docstring_is_counted_at_its_start_line() -> None:
    source = 'def check():\n    """\\u4e2d\\u6587 docstring"""\n    return True\n'

    assert analyze_source(source).cjk_comment_lines == frozenset({2})


def test_src_cjk_comment_lines_do_not_exceed_baseline() -> None:
    current = scan_source_tree(ROOT / "src")
    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    baseline_value = baseline["cjk_comment_lines"]
    difference = current.cjk_comment_lines - baseline_value

    assert current.cjk_comment_lines <= baseline_value, (
        "CJK comment ratchet exceeded: "
        f"current={current.cjk_comment_lines}, baseline={baseline_value}, "
        f"difference={difference:+d}; scanned_files={current.scanned_files}, "
        f"comment_total={current.comment_total}, "
        f"comment_line_total={current.comment_line_total}"
    )
